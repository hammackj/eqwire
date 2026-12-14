//! EverQuest Legends' messages, put the way EverQuest sends them, so the
//! readers written for EverQuest read Legends too.
//!
//! Legends (client of 2026-12-08) speaks EverQuest's session layer and
//! sends most of the same messages, under opcodes of its own and with a
//! few fields added. [`to_eq`] takes a Legends application packet and
//! gives the packet EverQuest would have sent: its opcode, and its body
//! re-laid where the layouts differ. Every value is carried over, never
//! made up; a message whose layout differs in a way not read here is left
//! out rather than guessed. So is every message with no EverQuest
//! counterpart: some readers go by content (a spawn is a spawn wherever it
//! comes), and a Legends message must not be read for an EverQuest one it
//! happens to resemble or share a number with. Items, recipes and tasks
//! are read from Legends' own messages, which carry them as EverQuest's
//! do.
//!
//! Read on 2026-12-08 from a capture of one character's first hour on the
//! new client: login, New Sebilis Expedition, Northern Desert of Ro, the
//! Oasis of Marr, Timorous Deep, Field of Bone, and Kurn's Tower; four
//! `/loc`s, kills, and a hail.
//!
//! | what                 | EverQuest       | Legends         | differs                       |
//! |----------------------|-----------------|-----------------|-------------------------------|
//! | zone-in              | (by content)    | `5fc1`          | not at all                    |
//! | spawn                | `111c`, `6649`  | `330b`, `365b`  | see [`spawn`]                 |
//! | position update      | `2c7e`, 28 B    | `6946`, 28 B    | see [`update`]                |
//! | own position         | `2c7e`, 42 B    | `6946`, 46 B    | see [`own`]                   |
//! | doors                | `250d`          | `5261`          | see [`doors`]                 |
//! | zone points          | `03e5`          | `2d21`          | see [`points`]                |
//! | zone change          | `276d`          | `02fd`          | see [`zone_change`]           |
//! | AA rank              | `6ddb`          | `026a`          | see [`aa_rank`]               |
//! | calendar             | `d675`          | `65f1`          | not at all (sent empty)       |
//! | died                 | `87b5`, 40 B    | `02ce`, 48 B    | 8 bytes more at the end       |
//! | left                 | `4dce`          | `6e03`          | not at all                    |
//! | gone                 | `ea36`          | `89b2`          | not at all                    |
//! | NPC speaks           | `2abd`          | `5c6a`          | not at all                    |
//! | consider             | `74e2`, 32 B    | (2026-12-09: `55dd`, 24 B) | the last 8 bytes left off |
//! | the client speaks    | `fcf9`          | `2536`          | not at all                    |
//!
//! The opcodes are those of the 2026-12-08 client; a patch the next day
//! renumbered every one, see [`CLIENT_2026_12_09`]. A capture is read by
//! the client whose spawns it holds ([`client_of`]).
//!
//! Not yet seen: the event list, and a task step done (no task was updated
//! in the capture), so where task steps were done, and kills that counted
//! for one, are not read for Legends yet.

use crate::stream::AppPacket;
use crate::{aa, calendar, consider, door, movement, teleport, zoneline};

/// One Legends client's opcodes. A patch renumbers them all. Across the
/// one seen (2026-12-08 to 12-09) the layouts stayed the same but for
/// positions: a spawn's x, y and z moved (see [`spawn`]), and position
/// updates and the character's own position changed in ways not read, so
/// the newer client's are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client {
    pub name: &'static str,
    zone_in: u16,
    spawns: &'static [u16],
    /// Where a spawn's x, y and z sit, see [`spawn`].
    spawn_xyz: SpawnXyz,
    /// Position updates, if they are read.
    moves: Option<u16>,
    /// The size of the character's own position, if it is read.
    own: Option<usize>,
    doors: u16,
    points: u16,
    died: u16,
    aa_rank: u16,
    zone_change: u16,
    /// Not seen in the 2026-12-08 client's capture.
    consider: Option<u16>,
    /// Messages laid out exactly as EverQuest's: (Legends, EverQuest).
    same: &'static [(u16, u16)],
}

/// The client of 2026-12-08, from the capture described above.
pub const CLIENT_2026_12_08: Client = Client {
    name: "2026-12-08",
    zone_in: 0x5fc1,
    spawns: &[0x330b, 0x365b],
    spawn_xyz: SpawnXyz::Dec08,
    moves: Some(0x6946),
    own: Some(46),
    doors: 0x5261,
    points: 0x2d21,
    died: 0x02ce,
    aa_rank: 0x026a,
    zone_change: 0x02fd,
    consider: None,
    same: &[
        (0x65f1, calendar::SCHEDULE),
        (0x6e03, movement::REMOVE),
        (0x89b2, movement::DELETE),
        (0x5c6a, teleport::SAYS),
        (0x2536, teleport::ASKS),
    ],
};

/// The client of 2026-12-09, matched to the one before from two days'
/// captures (Paineel, Toxxulia, Old Paineel, Nagafen's Lair), each
/// message by what reads it: the zone-in (28 of 31 read), spawns (one
/// opcode where there were two), position updates, doors, zone points, AA
/// ranks and zone changes by their readers; deaths and departures by the
/// spawn ids they name (99%); NPC speech and the character's lines by the
/// speech readers (Froggy's line; "Hail, voidling"); the calendar by its
/// 17 bytes, the same as before; the consider by the log's consider lines
/// (25 of 25); a spawn's position by NPCs that stand still (427 of
/// today's spawns on a spot the older client placed one of that name, the
/// heading the same on 391). Not mapped: "gone" (two candidates, neither clearly it; a
/// departure says the same) and the character's own position (50 bytes,
/// laid out anew), and position updates (28 bytes still, but the first
/// update of 1,700 spawns never where the spawn stood as read either way).
pub const CLIENT_2026_12_09: Client = Client {
    name: "2026-12-09",
    zone_in: 0x7ee9,
    spawns: &[0x52b4],
    spawn_xyz: SpawnXyz::Dec09,
    // 0x35ea, 28 bytes and 50: not where the 12-08 client had them.
    moves: None,
    own: None,
    doors: 0x671b,
    points: 0x3af2,
    died: 0x1b15,
    aa_rank: 0x613f,
    zone_change: 0x0a1f,
    consider: Some(0x55dd),
    same: &[
        (0x0409, calendar::SCHEDULE),
        (0x6d51, movement::REMOVE),
        (0x21d7, teleport::SAYS),
        (0x5462, teleport::ASKS),
    ],
};

/// Every client known, newest first.
pub const CLIENTS: [Client; 2] = [CLIENT_2026_12_09, CLIENT_2026_12_08];

/// `p`, a Legends packet from `client`, as EverQuest would have sent it;
/// None for one with no EverQuest counterpart, or whose layout is not the
/// one read here.
pub fn to_eq(p: &AppPacket, client: &Client) -> Option<AppPacket> {
    let c = client;
    let o = p.opcode;
    let (opcode, body) = if c.spawns.contains(&o) {
        (movement::SPAWNS[0], spawn_as(&p.body, c.spawn_xyz)?)
    } else if Some(o) == c.moves && p.body.len() == 28 {
        (movement::UPDATE, update(&p.body)?)
    } else if Some(o) == c.moves && Some(p.body.len()) == c.own {
        (movement::UPDATE, own(&p.body)?)
    } else if o == c.doors {
        (door::DOORS, doors(&p.body)?)
    } else if o == c.points {
        (door::ZONE_POINTS, points(&p.body)?)
    } else if o == c.died && p.body.len() == 48 {
        (movement::DEATH, p.body[..40].to_vec())
    } else if o == c.aa_rank {
        (aa::AA, aa_rank(&p.body)?)
    } else if Some(o) == c.consider && p.body.len() == 24 {
        // Read only as far as Legends sends it, see [`crate::consider`].
        (consider::CONSIDER, p.body.clone())
    } else if o == c.zone_change {
        (zoneline::ZONE_CHANGE, zone_change(&p.body)?)
    } else if o == c.zone_in {
        // Read by its content; its number is not EverQuest's.
        (o, p.body.clone())
    } else {
        let (_, to) = c.same.iter().find(|(from, _)| *from == o)?;
        (*to, p.body.clone())
    };
    Some(AppPacket {
        opcode,
        body,
        ..p.clone()
    })
}

/// Which client sent `packets`: the one whose spawn opcodes carry the most
/// spawns; the newest if none do.
pub fn client_of(packets: &[AppPacket]) -> Client {
    CLIENTS
        .into_iter()
        .max_by_key(|c| {
            let n = packets
                .iter()
                .filter(|p| {
                    c.spawns.contains(&p.opcode) && spawn_as(&p.body, c.spawn_xyz).is_some()
                })
                .count();
            // Ties (none at all) go to the newest, first in the list.
            (n, c.name)
        })
        .unwrap_or(CLIENT_2026_12_09)
}

/// The client whose spawn `p` is, if it is one: for a reader that sees
/// packets one at a time, to follow from the first spawn on.
pub fn client_for(p: &AppPacket) -> Option<Client> {
    CLIENTS
        .into_iter()
        .find(|c| c.spawns.contains(&p.opcode) && spawn_as(&p.body, c.spawn_xyz).is_some())
}

/// Every packet of a Legends capture, as EverQuest would have sent it.
pub fn all_to_eq(packets: &[AppPacket]) -> Vec<AppPacket> {
    let client = client_of(packets);
    packets.iter().filter_map(|p| to_eq(p, &client)).collect()
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Why a zone change was asked for, as Legends says a translocator sent
/// you: EverQuest's 7 for an NPC's teleport.
const TRANSLOCATED: i32 = 11;
/// EverQuest's why for a teleport.
const TELEPORTED: i32 = 7;

/// A zone change: EverQuest's layout, but an NPC's teleport is why 11
/// (EverQuest 7; its 11 is going back into the same zone). Seen twice,
/// both translocators: the Oasis of Marr's to Timorous Deep and Timorous
/// Deep's to the Field of Bone, each a few seconds after the character
/// named a destination the translocator offered in brackets. On foot is
/// 0 and through a door 1, as in EverQuest. Only a change the teleport
/// reader can tie to such an NPC is kept as a teleport, so an 11 that
/// means something else in Legends is not taken for one.
pub fn zone_change(b: &[u8]) -> Option<Vec<u8>> {
    let c = zoneline::parse_change(b)?;
    let mut out = b.to_vec();
    if c.why == TRANSLOCATED {
        out[88..92].copy_from_slice(&TELEPORTED.to_le_bytes());
    }
    Some(out)
}

/// A 19-bit signed field, `shift` bits up `w`, as EverQuest packs one: in
/// the low 19 bits, the rest zero.
fn field19(w: u32, shift: u32) -> u32 {
    (w >> shift) & 0x7ffff
}

/// A position update. Both games pack x, y and z as 19-bit signed eighths
/// and the heading in 12 bits (2048 a turn, 0 toward /loc's first number
/// growing), but in other places:
///
/// | what    | EverQuest           | Legends                 |
/// |---------|---------------------|-------------------------|
/// | id      | 0 (u16), then 0     | the same                |
/// | heading | 20, bits 0–11       | 8, bits 13–24           |
/// | x       | 16, bits 0–18       | 16, bits 12–30          |
/// | y       | 12, bits 0–18       | 20, bits 10–28          |
/// | z       | 8, bits 0–18        | 24, bits 0–18           |
///
/// Found against the character's spawn message, which carries the same
/// packing (below), and the character's own position, which the client
/// sends as plain floats ([`own`]): of 177 spawns whose first update came
/// in the capture, 101 read the same x to 3 units and 126 the same y (the
/// rest had moved). The heading read within 64 of the way the spawn went
/// between two updates in 6,932 of 10,239 steps; nothing else came close.
pub fn update(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() != 28 || b[2..4] != [0, 0] {
        return None;
    }
    let w = |o| u32_at(b, o).expect("28 bytes");
    let mut out = vec![0u8; 28];
    out[..8].copy_from_slice(&b[..8]);
    out[8..12].copy_from_slice(&field19(w(24), 0).to_le_bytes());
    out[12..16].copy_from_slice(&field19(w(20), 10).to_le_bytes());
    out[16..20].copy_from_slice(&field19(w(16), 12).to_le_bytes());
    out[20..24].copy_from_slice(&((w(8) >> 13) & 0xfff).to_le_bytes());
    Some(out)
}

/// The client's own position, plain floats in both games:
///
/// | what               | EverQuest (42 B) | Legends (46 B) |
/// |--------------------|------------------|----------------|
/// | sequence, id, 0    | 0, 2, 4          | the same       |
/// | (not read)         | —                | 6, 0xffffffff  |
/// | y                  | 6                | 42             |
/// | animation          | 10               | 10             |
/// | y's change a tick  | 14               | 26             |
/// | x                  | 18               | 30             |
/// | x's change a tick  | 22               | 18             |
/// | heading, 12 bits   | 26               | 22             |
/// | z                  | 30               | 14             |
///
/// Found with four `/loc`s typed while walking (278.49, −104.05, −20.19
/// read 278.49, −104.05, −20.19 from the message before it); walking
/// toward a smaller x read a heading of 1004, and back 2045.
pub fn own(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() != 46 || b[4..6] != [0, 0] {
        return None;
    }
    let mut out = vec![0u8; movement::OWN_LEN];
    out[..6].copy_from_slice(&b[..6]);
    for (to, from) in [(6, 42), (10, 10), (14, 26), (18, 30), (22, 18), (30, 14)] {
        out[to..to + 4].copy_from_slice(&b[from..from + 4]);
    }
    let heading = u32_at(b, 22)? & 0xfff;
    out[26..30].copy_from_slice(&heading.to_le_bytes());
    Some(out)
}

/// The length of EverQuest's spawn message from its position to its end.
const EQ_TAIL: usize = 95;

/// A spawn. The same fields in the same order as EverQuest's, with three
/// added and the position packed as in [`update`]; `e` is the byte after
/// the name's NUL, `n` the count of the list:
///
/// | what                        | EverQuest      | Legends        |
/// |-----------------------------|----------------|----------------|
/// | spawn id, level, NPC flag   | e, e+4, e+21   | the same       |
/// | the list: count, then n u32 | e+35           | e+39           |
/// | class (u32)                 | e+89+4n        | e+95+4n (c)    |
/// | (not read; flags, 0x22 for a pet) | —        | c+4 (u32)      |
/// | stance, then the title      | +5, +8 from the class | +9, +12 |
/// | the owner's id              | title, NUL, 2, then u32 | the same |
/// | position: z, y, x, heading  | end−95         | 33 before the tag, see [`SpawnXyz`] |
/// | the 16-character tag        | end−66         | end−70         |
///
/// EverQuest's reader refuses a spawn whose byte at end−76 is not 0, to
/// tell its layout from the one before; Legends has no such byte, and it
/// is set to 0.
///
/// Read across 1,700 spawns in six zones: merchants class 41, guards 1,
/// pets' titles their owner's, every one with the 16-character tag 70
/// bytes from its end. The character's own spawn put it where its client
/// said it stood. The heading was the hardest to place: a standing NPC
/// sends no updates, so it was read against spawns' first updates, of
/// which 220 of 905 gave the very same heading at this spot (the rest had
/// turned), and no other spot more than 31.
///
/// The bytes between what is read are carried over as they come, so the
/// result is EverQuest's shape, not a copy of a message EverQuest sent.
/// Where a Legends spawn's x, y and z sit, as u32s from the position
/// block (33 bytes before the tag), each 19-bit signed eighths: (where,
/// lowest bit). The heading is at 4, bits 13–24, in both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnXyz {
    /// x 12 (bit 12), y 16 (bit 10), z 20 (bit 0).
    Dec08,
    /// x 20, y 16, z 8, each from bit 0: found from where NPCs that speak
    /// said they stood (4 of 4), then 427 standing NPCs.
    Dec09,
}

/// A spawn as the 2026-12-08 client sent it, see [`spawn_as`].
pub fn spawn(b: &[u8]) -> Option<Vec<u8>> {
    spawn_as(b, SpawnXyz::Dec08)
}

/// A spawn, its x, y and z where `xyz` says.
pub fn spawn_as(b: &[u8], xyz: SpawnXyz) -> Option<Vec<u8>> {
    if b.len() < 200 {
        return None;
    }
    let e = b.iter().take(80).position(|&c| c == 0)? + 1;
    let n = *b.get(e + 39)? as usize;
    let c = e + 95 + 4 * n;
    // Byte, stance, 2 bytes, then the title and its NUL.
    let title = c + 12;
    let title_end = title + b.get(title..)?.iter().position(|&c| c == 0)?;
    let owner_end = title_end + 1 + 2 + 4;
    let tag = b.len() - 70;
    let pos = tag.checked_sub(33)?;
    if owner_end > pos {
        return None;
    }
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&b[..e + 35]);
    out.push(n as u8);
    out.extend_from_slice(b.get(e + 40..e + 40 + 4 * n)?);
    // 53 bytes to the class in EverQuest, 55 in Legends.
    out.extend_from_slice(&b[e + 40 + 4 * n..e + 40 + 4 * n + 53]);
    out.extend_from_slice(&b[c..c + 4]);
    out.extend_from_slice(&b[c + 8..owner_end]);
    out.extend_from_slice(&b[owner_end..pos]);
    let w = |o| u32_at(b, pos + o).expect("before the tag");
    let mut tail = vec![0u8; EQ_TAIL];
    let (z, y, x) = match xyz {
        SpawnXyz::Dec08 => (field19(w(20), 0), field19(w(16), 10), field19(w(12), 12)),
        SpawnXyz::Dec09 => (field19(w(8), 0), field19(w(16), 0), field19(w(20), 0)),
    };
    tail[0..4].copy_from_slice(&z.to_le_bytes());
    tail[4..8].copy_from_slice(&y.to_le_bytes());
    tail[8..12].copy_from_slice(&x.to_le_bytes());
    tail[12..16].copy_from_slice(&((w(4) >> 13) & 0xfff).to_le_bytes());
    tail[29..95].copy_from_slice(&b[tag..tag + 66]);
    out.extend_from_slice(&tail);
    Some(out)
}

/// An AA rank: EverQuest's, with one byte more in the 32 not read after
/// the points spent (33 in Legends). Every field read lines up on either
/// side of it: across one login's 266 ranks, each read to its last byte,
/// as all classes (bits 1–16) for the general AAs and in steps of their
/// cost for points spent.
pub fn aa_rank(b: &[u8]) -> Option<Vec<u8>> {
    let n = u32_at(b, 37)? as usize;
    let m = u32_at(b, 41 + 4 * n)? as usize;
    if n > 16 || m > 16 {
        return None;
    }
    // The lists, kind, spell, 4 not read, timer, recast, classes, top
    // rank, previous, next, points spent.
    let unread = 45 + 4 * n + 4 * m + 12 + 16 + 12;
    if b.len() < unread + 33 {
        return None;
    }
    let mut out = b[..unread].to_vec();
    out.extend_from_slice(&b[unread + 1..]);
    Some(out)
}

const DOOR: usize = 160;
const EQ_DOOR: usize = 136;

/// The doors message: one record per door, 160 bytes (EverQuest 136):
///
/// | what                          | EverQuest | Legends     |
/// |-------------------------------|-----------|-------------|
/// | model, position, heading, …   | 0–71      | the same    |
/// | size (u32)                    | 72        | 76          |
/// | door id                       | 80 (u32)  | 84 (u8)     |
/// | open type (u8)                | 84        | 85          |
/// | parameter (i32)               | 88        | 88          |
///
/// Read across 106 doors in seven zones. The parameter of a door of open
/// type 58 names a zone point, as in EverQuest: the Northern Desert of
/// Ro's New Sebilis entrance (parameter 5) and point 5 there, which leads
/// to New Sebilis; the expedition's door out (57, parameter 1) and its
/// point 1, back to the desert.
pub fn doors(b: &[u8]) -> Option<Vec<u8>> {
    if b.is_empty() || !b.len().is_multiple_of(DOOR) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / DOOR * EQ_DOOR);
    for r in b.as_chunks::<DOOR>().0 {
        let mut d = [0u8; EQ_DOOR];
        d[..72].copy_from_slice(&r[..72]);
        d[72..76].copy_from_slice(&r[76..80]);
        d[80] = r[84];
        d[84] = r[85];
        d[88..92].copy_from_slice(&r[88..92]);
        out.extend_from_slice(&d);
    }
    Some(out)
}

const POINT: usize = 40;
const EQ_POINT: usize = 32;

/// The zone points message: a count, then 40 bytes a point (EverQuest
/// 32), then 40 not read (EverQuest 32). A point's first 24 bytes are
/// EverQuest's (number, where you arrive, the zone and instance); the 16
/// after are zero, as EverQuest's 8 are.
pub fn points(b: &[u8]) -> Option<Vec<u8>> {
    let n = u32_at(b, 0)? as usize;
    if n > 500 || b.len() != 4 + n * POINT + POINT {
        return None;
    }
    let mut out = Vec::with_capacity(4 + (n + 1) * EQ_POINT);
    out.extend_from_slice(&b[..4]);
    for r in b[4..4 + n * POINT].as_chunks::<POINT>().0 {
        if r[24..].iter().any(|&c| c != 0) {
            return None;
        }
        out.extend_from_slice(&r[..EQ_POINT]);
    }
    out.extend_from_slice(&[0u8; EQ_POINT]);
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::spawn::{read_npc, tests::SPAWNED};
    use crate::stream::Flow;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn any_packet() -> AppPacket {
        let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 7000);
        let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40001);
        AppPacket {
            flow: Flow { src: a, dst: b },
            session: 1,
            ts: 0.0,
            opcode: 0,
            body: Vec::new(),
        }
    }

    /// Legends' packing of x, y, z (eighths) and a heading, at `w(4)` to
    /// `w(20)` of a 24-byte block.
    fn packed(x: f32, y: f32, z: f32, heading: u32) -> [u8; 24] {
        let e = |v: f32| ((v * 8.0) as i32 as u32) & 0x7ffff;
        let mut b = [0u8; 24];
        b[4..8].copy_from_slice(&(heading << 13).to_le_bytes());
        b[12..16].copy_from_slice(&(e(x) << 12).to_le_bytes());
        b[16..20].copy_from_slice(&(e(y) << 10).to_le_bytes());
        b[20..24].copy_from_slice(&e(z).to_le_bytes());
        b
    }

    /// A Legends NPC spawn: `name`, level, class, title, standing at x, y, z.
    pub(crate) fn legends_spawn(
        name: &str,
        level: u8,
        class: u8,
        title: &str,
        at: [f32; 3],
        heading: u32,
    ) -> Vec<u8> {
        let mut b = name.as_bytes().to_vec();
        b.push(0);
        let e = b.len();
        b.resize(e + 95 + 4, 0);
        b[e..e + 4].copy_from_slice(&0x2d83u32.to_le_bytes());
        b[e + 4] = level;
        b[e + 21] = 1;
        b[e + 39] = 1;
        let c = e + 99;
        b.resize(c + 12, 0);
        b[c] = class;
        b[c + 4] = 2;
        b[c + 9] = 100;
        b.extend_from_slice(title.as_bytes());
        b.extend_from_slice(&[0; 1 + 2 + 4]);
        b.extend_from_slice(&[0; 40]);
        // The position block starts 33 bytes before the tag; the 0 is 10
        // before it.
        let block = packed(at[0], at[1], at[2], heading);
        b.extend_from_slice(&block[..]);
        b.extend_from_slice(&[0; 9]);
        b.extend_from_slice(SPAWNED);
        b.extend_from_slice(&[0; 54]);
        b
    }

    #[test]
    fn a_legends_spawn_reads_as_everquest_s() {
        let b = legends_spawn(
            "Klok_Rento00",
            50,
            41,
            "Smithing Supplies",
            [298.0, -101.5, -20.125],
            1024,
        );
        let n = read_npc(&spawn(&b).unwrap()).expect("an NPC");
        assert_eq!(
            (n.name.as_str(), n.level, n.class, n.title.as_str()),
            ("Klok Rento", 50, 41, "Smithing Supplies")
        );
        assert_eq!((n.x, n.y, n.z, n.heading), (298.0, -101.5, -20.125, 1024));
    }

    /// The 2026-12-09 client's spawn: x, y and z each from bit 0, at 20,
    /// 16 and 8 of the position block; the heading where it was.
    #[test]
    fn a_2026_12_09_spawn_is_placed_by_its_own_layout() {
        let mut b = legends_spawn("Klok_Rento00", 50, 41, "", [0.0; 3], 1024);
        let block = b.len() - 70 - 33;
        let put = |b: &mut Vec<u8>, o: usize, v: f32| {
            let w = ((v * 8.0) as i32 as u32 & 0x7ffff) | 0xfff8_0000;
            b[block + o..block + o + 4].copy_from_slice(&w.to_le_bytes());
        };
        put(&mut b, 20, 298.0);
        put(&mut b, 16, -101.5);
        put(&mut b, 8, -20.125);
        let n = read_npc(&spawn_as(&b, SpawnXyz::Dec09).unwrap()).expect("an NPC");
        assert_eq!((n.x, n.y, n.z, n.heading), (298.0, -101.5, -20.125, 1024));
    }

    #[test]
    fn a_pet_stays_a_pet() {
        let mut b = legends_spawn("Zektik00", 23, 7, "", [1.0, 2.0, 3.0], 0);
        // The owner's id, after the empty title's NUL and two bytes.
        let at = b.iter().rposition(|&c| c == 100).unwrap() + 3 + 1 + 2;
        b[at..at + 4].copy_from_slice(&0x33fdu32.to_le_bytes());
        assert!(read_npc(&spawn(&b).unwrap()).is_none());
    }

    #[test]
    fn an_update_reads_as_everquest_s() {
        let mut b = vec![0u8; 28];
        b[..2].copy_from_slice(&0x35a8u16.to_le_bytes());
        b[4..28].copy_from_slice(&packed(-12.5, 447.0, -21.75, 2045));
        let p = AppPacket {
            opcode: CLIENT_2026_12_08.moves.unwrap(),
            body: b,
            ..any_packet()
        };
        let u = movement::parse_update(&to_eq(&p, &CLIENT_2026_12_08).unwrap()).unwrap();
        assert_eq!(
            (u.id, u.x, u.y, u.z, u.heading),
            (0x35a8, -12.5, 447.0, -21.75, 2045)
        );
    }

    #[test]
    fn the_client_s_own_position_reads_as_everquest_s() {
        let mut b = vec![0u8; 46];
        b[2..4].copy_from_slice(&0x35e3u16.to_le_bytes());
        b[6..10].copy_from_slice(&[0xff; 4]);
        b[14..18].copy_from_slice(&(-20.19f32).to_le_bytes());
        b[22..26].copy_from_slice(&0x907803ecu32.to_le_bytes());
        b[30..34].copy_from_slice(&278.49f32.to_le_bytes());
        b[42..46].copy_from_slice(&(-104.05f32).to_le_bytes());
        let p = AppPacket {
            opcode: CLIENT_2026_12_08.moves.unwrap(),
            body: b,
            ..any_packet()
        };
        let u = movement::parse_own(&to_eq(&p, &CLIENT_2026_12_08).unwrap()).unwrap();
        assert_eq!(
            (u.id, u.x, u.y, u.z, u.heading),
            (0x35e3, 278.49, -104.05, -20.19, 1004)
        );
    }

    #[test]
    fn an_aa_rank_reads_as_everquest_s() {
        let eq = crate::aa::tests::rank_bytes(&[[159, 10, 0, 0, 0, 1]]);
        // Legends' extra byte, among the 32 not read before the effects.
        let unread = eq.len() - 4 - 24 - 32;
        let mut b = eq.clone();
        b.insert(unread + 7, 0x55);
        assert_eq!(b.len(), 154, "the size seen for one effect");
        assert_eq!(aa_rank(&b).unwrap(), {
            let mut want = eq.clone();
            want[unread + 6] = 0x55;
            want
        });
        let r = crate::aa::parse_body(&aa_rank(&b).unwrap()).unwrap();
        assert_eq!((r.id, r.rank, r.max_rank), (900, 3, 5));
        assert_eq!((r.effects[0].spa, r.effects[0].base), (159, 10));
        // EverQuest's own, a byte short, is not Legends'.
        assert!(aa_rank(&eq).is_none_or(|b| crate::aa::parse_body(&b).is_none()));
    }

    #[test]
    fn a_translocator_is_a_teleport() {
        use crate::zoneline::tests::change;
        let c = |why| {
            let b = zone_change(&change(96, [6015.0, 3483.0, 1.0], why, 1)).unwrap();
            zoneline::parse_change(&b).unwrap().why
        };
        assert_eq!((c(11), c(0), c(1)), (TELEPORTED, 0, 1));
    }

    #[test]
    fn a_portal_names_its_point() {
        let mut r = [0u8; DOOR];
        r[..14].copy_from_slice(b"NSEENTRANCE101");
        for (i, v) in [2434.0f32, -808.0, -1.0, 0.0].iter().enumerate() {
            r[32 + 4 * i..36 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        r[76..80].copy_from_slice(&100u32.to_le_bytes());
        r[84] = 7;
        r[85] = 58;
        r[88..92].copy_from_slice(&5i32.to_le_bytes());
        let d = &door::parse_doors(&doors(&r).unwrap()).unwrap()[0];
        assert_eq!(
            (d.name.as_str(), d.id, d.open_type, d.param, d.size),
            ("NSEENTRANCE101", 7, 58, 5, 100)
        );
        assert_eq!((d.x, d.y), (2434.0, -808.0));
    }

    #[test]
    fn points_read_as_everquest_s() {
        let mut b = 2u32.to_le_bytes().to_vec();
        for (i, zone) in [(1u32, 34u16), (5, 99)] {
            let mut r = [0u8; POINT];
            r[..4].copy_from_slice(&i.to_le_bytes());
            r[4..8].copy_from_slice(&639.5f32.to_le_bytes());
            r[16..20].copy_from_slice(&999.0f32.to_le_bytes());
            r[20..22].copy_from_slice(&zone.to_le_bytes());
            b.extend_from_slice(&r);
        }
        b.extend_from_slice(&[0x93; POINT]);
        let pts = door::parse_points(&points(&b).unwrap()).unwrap();
        assert_eq!(
            pts.iter()
                .map(|p| (p.index, p.to_zone_id, p.x))
                .collect::<Vec<_>>(),
            [(1, 34, 639.5), (5, 99, 639.5)]
        );
        // Anything in the 16 bytes EverQuest has no room for.
        b[4 + 30] = 1;
        assert!(points(&b).is_none());
    }

    #[test]
    fn an_opcode_with_no_counterpart_cannot_pass_for_one() {
        // Legends' 0x2abd would be EverQuest's NPC speech.
        let p = AppPacket {
            opcode: teleport::SAYS,
            body: vec![1, 2, 3],
            ..any_packet()
        };
        assert!(to_eq(&p, &CLIENT_2026_12_08).is_none());
        let p = AppPacket {
            opcode: 0x5c6a,
            ..p
        };
        assert_eq!(
            to_eq(&p, &CLIENT_2026_12_08).unwrap().opcode,
            teleport::SAYS
        );
    }

    /// A patch renumbers every opcode: a capture is read by the client
    /// whose spawns it holds, and the other client's numbers mean nothing.
    #[test]
    fn a_capture_is_read_by_the_client_whose_spawns_it_holds() {
        let spawn_from = |client: &Client| AppPacket {
            opcode: client.spawns[0],
            body: legends_spawn("Klok_Rento00", 50, 41, "", [1.0, 2.0, 3.0], 0),
            ..any_packet()
        };
        let said = |opcode| AppPacket {
            opcode,
            body: vec![1, 2, 3],
            ..any_packet()
        };
        let newer = [spawn_from(&CLIENT_2026_12_09), said(0x21d7), said(0x5c6a)];
        assert_eq!(client_of(&newer), CLIENT_2026_12_09);
        assert_eq!(client_for(&newer[0]), Some(CLIENT_2026_12_09));
        assert_eq!(client_for(&newer[1]), None);
        let ops: Vec<u16> = all_to_eq(&newer).iter().map(|p| p.opcode).collect();
        assert_eq!(ops, [movement::SPAWNS[0], teleport::SAYS]);
        let older = [spawn_from(&CLIENT_2026_12_08), said(0x21d7), said(0x5c6a)];
        assert_eq!(client_of(&older), CLIENT_2026_12_08);
        let ops: Vec<u16> = all_to_eq(&older).iter().map(|p| p.opcode).collect();
        assert_eq!(ops, [movement::SPAWNS[0], teleport::SAYS]);
        // The older client's own position is read; the newer one's is not.
        let own = |len| AppPacket {
            opcode: 0x35ea,
            body: vec![0; len],
            ..any_packet()
        };
        assert!(to_eq(&own(50), &CLIENT_2026_12_09).is_none());
        assert!(to_eq(&own(28), &CLIENT_2026_12_09).is_none());
    }
}
