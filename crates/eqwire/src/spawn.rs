//! Where NPCs stand: the spawn messages the server sends at zone-in, one
//! per spawn, and the zone-in message that says which zone they are in.
//!
//! A spawn, as far as it is read (EverQuest, December 2026; offsets from
//! the end of the name):
//!
//! | where        | what                                                   |
//! |--------------|--------------------------------------------------------|
//! | 0            | name, NUL-terminated ("Channeler_Olaemos00")           |
//! | +0           | spawn id (u32): this zone boot's, not the NPC's        |
//! | +4           | level (u8)                                             |
//! | +21          | 1 for an NPC, 0 for a player                           |
//! | +35          | a count n, then n u32s                                 |
//! | +36+4n+53    | class (u8: 41 merchant, 40 banker, 70 alternate        |
//! |              | currency, 71 mercenary liaison), then 4 zero bytes, a  |
//! |              | byte 100, 2 more, and the title ("Wizard Spells 1-25") |
//! | end − 95     | the position, 16 bytes, below                          |
//! | end − 76     | 0 (in the layout read here; never 0 in the one before) |
//! | end − 66     | a 16-character tag: all '0' for a spawned NPC, an id   |
//! |              | for one placed in a guild hall or house                |
//!
//! The position is four u32s: z, y and x in the low 19 bits of the first
//! three (signed, in eighths), the heading in the low 12 bits of the fourth
//! (2048 a full turn, 0 north, as ShowEQ reads it: of 866 standing spawns,
//! 710 gave the very same heading in their first position update and the
//! rest a small turn; none reached 2048). The upper bits hold deltas,
//! by ShowEQ's layout. Checked
//! against the layout before (opcode a5bf, read against the character's
//! own position to the eighth): of 408 Plane of Knowledge spawns seen under
//! both, 383 to 393 agree per value, the rest being NPCs that walk.
//!
//! The layout before this one (until a patch in late November 2026) is
//! not read. Most of its spawns fail the check at end − 76; those that pass
//! read y 0 and heading 0, which in the current layout almost never happens
//! (2 of 2,489 for y), so a zone where most spawns read so is refused whole
//! rather than placed wrong.
//!
//! What is not kept: players (never read past the flag), and the spawns
//! that belong to one: pets, warders, familiars and mercenaries, whose
//! title is their owner's name (`<owner>'s Pet`) and whose names end in
//! long numbers. Placed NPCs and guild halls are left out too: where those
//! stand is a guild's choice, not the game's.
//!
//! The server sends a zone's spawns *before* its zone-in message, so which
//! zone a spawn is in is only known once the zone-in arrives. [`Placer`]
//! holds a session's spawns until then (zoning starts a new session, see
//! [`crate::stream::AppPacket::session`]); spawns after it, such as
//! respawns, are placed straight away.
//!
//! The zone-in message: the zone's short name, its long name, zero bytes
//! and the short name again (NUL-terminated each), then 5 bytes and the
//! zone id (u16)
//! ("poknowledge", "The Plane of Knowledge", 202). For an instance the
//! long name is the instance's and the second short name is the zone it
//! copies ("polove_mission", "Plane of Love: Queen of Thorns", "polove",
//! 2271); the base zone's id is not in the message.

use crate::stream::{AppPacket, Flow};
use serde::Serialize;
use std::collections::HashMap;

/// Stored with each NPC record.
pub const LAYOUT: &str = "npc-2026-12-01";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Npc {
    /// As spawned, "Channeler_Olaemos00".
    pub spawn_name: String,
    /// As the logs write it, "Channeler Olaemos".
    pub name: String,
    /// `name` lowercased, as creatures and vendors are keyed.
    pub name_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub title: String,
    pub class: u8,
    pub level: u8,
    pub zone: String,
    pub zone_id: u16,
    /// As the wire has them (not /loc's y, x order), in game units.
    pub x: f32,
    pub y: f32,
    pub z: f32,
    /// 2048 a full turn; 0 north.
    pub heading: u16,
}

impl Npc {
    /// The store's key: zone, name and where.
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.zone,
            self.name_key,
            self.x.round() as i32,
            self.y.round() as i32
        )
    }
}

/// Stored with each level record.
pub const LEVEL_LAYOUT: &str = "npclevel-2026-12-07";

/// A creature seen at a level in a zone, so its level is known without
/// conning it. One record per zone, creature and level; the store's `seen`
/// counts the spawns seen at it, so a creature's records together give its
/// range and how its spawns spread across it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Level {
    pub npc: String,
    pub npc_key: String,
    pub zone: String,
    pub zone_id: u16,
    pub level: u8,
}

impl Level {
    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.zone, self.npc_key, self.level)
    }

    pub fn name(&self) -> String {
        format!("{} L{}", self.npc, self.level)
    }
}

/// The levels of the NPCs placed (as [`Placer`] gives them): one per spawn
/// standing somewhere, so a spawn listed again (a second client, a second
/// zone-in) is not counted twice.
pub fn levels(placed: &[(Npc, f64)]) -> Vec<(Level, f64)> {
    let mut spawns = std::collections::HashSet::new();
    placed
        .iter()
        .filter(|(n, _)| n.level > 0 && spawns.insert((n.key(), n.level)))
        .map(|(n, ts)| {
            (
                Level {
                    npc: n.name.clone(),
                    npc_key: n.name_key.clone(),
                    zone: n.zone.clone(),
                    zone_id: n.zone_id,
                    level: n.level,
                },
                *ts,
            )
        })
        .collect()
}

/// Stored with each zone record.
pub const ZONE_LAYOUT: &str = "zone-2026-12-01";

/// A zone, from its zone-in message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Zone {
    pub id: u16,
    pub short: String,
    /// The zone's name; for an instance, the instance's own ("Plane of
    /// Love: Queen of Thorns").
    #[serde(rename = "name")]
    pub long: String,
    /// The zone an instance is a copy of (`polove` for `polove_mission`);
    /// for any other zone, its own short name. Its id is not sent.
    pub base: String,
}

impl Zone {
    /// Guild halls (and the housing instances that look like them), whose
    /// NPCs are placed by players.
    pub fn is_player_built(&self) -> bool {
        self.short.starts_with("guildhall")
    }
}

/// The zone in a zone-in message, if the message is one.
pub fn parse_zone(body: &[u8]) -> Option<Zone> {
    let mut parts = body.splitn(3, |&b| b == 0);
    let short = parts.next()?;
    let long = parts.next()?;
    // Zero bytes, then the short name again.
    let after = body.get(short.len() + long.len() + 2..)?;
    let skip = after.iter().take_while(|&&b| b == 0).count();
    let from = short.len() + long.len() + 2 + skip;
    let again = body.get(from..)?.split(|&b| b == 0).next()?;
    let ok_short = |s: &[u8]| {
        (3..=32).contains(&s.len())
            && s.iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    };
    if !ok_short(short)
        || !ok_short(again)
        || !short.starts_with(again)
        || !(3..=64).contains(&long.len())
        || !long.iter().all(|b| (0x20..0x7f).contains(b))
    {
        return None;
    }
    let at = from + again.len() + 1 + 5;
    let id = u16::from_le_bytes(body.get(at..at + 2)?.try_into().ok()?);
    // The message is a few hundred bytes; three short strings at the start
    // of something long are a coincidence, not a zone.
    if id == 0 || !(200..2000).contains(&body.len()) {
        return None;
    }
    Some(Zone {
        id,
        short: String::from_utf8_lossy(short).into_owned(),
        long: String::from_utf8_lossy(long).into_owned(),
        base: String::from_utf8_lossy(again).into_owned(),
    })
}

/// "Channeler_Olaemos00" as the logs write it: "Channeler Olaemos".
pub fn display_name(spawn_name: &str) -> String {
    spawn_name
        .trim_start_matches('#')
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .replace('_', " ")
        .trim()
        .to_string()
}

/// A title that names an owner: "<owner>'s Pet", "<owner>'s Mercenary".
/// The owner is a player, so the spawn is not the world's and the title is
/// not kept.
fn owned(title: &str) -> bool {
    const OWNED: [&str; 8] = [
        "Pet",
        "Mercenary",
        "Warder",
        "Familiar",
        "Companion",
        "Minion",
        "Mount",
        // A cleric's or shaman's ward, named for its caster.
        "Ward",
    ];
    // The last possessive: "Orrin`s familiar00`s Mount" is a mount, owned
    // by a familiar owned by a player.
    let Some((owner, what)) = [title.rsplit_once("'s "), title.rsplit_once("`s ")]
        .into_iter()
        .flatten()
        .max_by_key(|(owner, _)| owner.len())
    else {
        return false;
    };
    // The first owner in the chain is one word: a player's name.
    let first = owner.split(['`', '\'']).next().unwrap_or(owner);
    !first.contains(' ') && OWNED.iter().any(|o| what.trim().eq_ignore_ascii_case(o))
}

/// The NPC in a spawn message, if it is one worth keeping, in `zone`.
pub fn parse_npc(body: &[u8], zone: &Zone) -> Option<Npc> {
    if zone.is_player_built() {
        return None;
    }
    read_npc(body).map(|n| n.placed(zone))
}

impl Npc {
    pub(crate) fn placed(mut self, zone: &Zone) -> Npc {
        self.zone = zone.short.clone();
        self.zone_id = zone.id;
        self
    }
}

/// Spawns held per session before its zone is known; a session that never
/// says (one under way when the capture began) holds no more than this.
const HOLD: usize = 5000;

/// Places spawns in their zone; see the module's notes on order.
#[derive(Default)]
pub struct Placer {
    /// A session's zone, or None for one refused (see the module's notes).
    zones: HashMap<(Flow, u32), Option<Zone>>,
    held: HashMap<(Flow, u32), Vec<(Npc, f64)>>,
}

/// Whether spawns read as the layout before this one would read.
fn old_layout(spawns: &[(Npc, f64)]) -> bool {
    let zeros = spawns
        .iter()
        .filter(|(n, _)| n.y == 0.0 && n.heading == 0)
        .count();
    spawns.len() >= 4 && zeros * 2 > spawns.len()
}

impl Placer {
    /// What `p` places: the NPCs whose zone is now known, with when each
    /// was seen. A zone-in places the spawns its session held.
    pub fn feed(&mut self, p: &AppPacket) -> Vec<(Npc, f64)> {
        let at = (p.flow.min(p.flow.reverse()), p.session);
        if let Some(z) = parse_zone(&p.body) {
            let held = self.held.remove(&at).unwrap_or_default();
            if z.is_player_built() || old_layout(&held) {
                self.zones.insert(at, None);
                return Vec::new();
            }
            let out = held.into_iter().map(|(n, ts)| (n.placed(&z), ts)).collect();
            self.zones.insert(at, Some(z));
            return out;
        }
        let Some(n) = read_npc(&p.body) else {
            return Vec::new();
        };
        match self.zones.get(&at) {
            Some(None) => Vec::new(),
            Some(Some(z)) => vec![(n.placed(z), p.ts)],
            None => {
                // Only the latest few sessions wait; an old one never will
                // hear its zone now.
                if self.held.len() >= 8 && !self.held.contains_key(&at) {
                    self.held.clear();
                }
                let h = self.held.entry(at).or_default();
                if h.len() < HOLD {
                    h.push((n, p.ts));
                }
                Vec::new()
            }
        }
    }
}

/// An NPC worth keeping, its zone not yet filled in.
pub(crate) fn read_npc(body: &[u8]) -> Option<Npc> {
    if body.len() < 200 {
        return None;
    }
    let e = body.iter().take(80).position(|&b| b == 0)? + 1;
    let spawn_name = &body[..e - 1];
    if spawn_name.len() < 3 || !spawn_name.iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    let spawn_name = String::from_utf8_lossy(spawn_name).into_owned();
    // A world NPC's name ends in a two-digit spawn number; a mercenary's in
    // a long one.
    let digits = spawn_name
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .count();
    if digits != 2 || *body.get(e + 21)? != 1 {
        return None;
    }
    let level = *body.get(e + 4)?;
    let n = *body.get(e + 35)? as usize;
    let c = e + 36 + 4 * n + 53;
    // After the class (a u32) and a byte, the stance (ShowEQ's `state`):
    // 100 standing, 110 sitting, 111 crouching, 115 kneeling, 102 a mount.
    // 0 is an aura or an object, not an NPC. Any other is a living NPC, so a
    // seated quest giver is read like a standing one.
    if body.get(c + 1..c + 5)? != [0, 0, 0, 0] || *body.get(c + 5)? == 0 {
        return None;
    }
    let class = body[c];
    let rest = body.get(c + 8..)?;
    let title = &rest[..rest.iter().position(|&b| b == 0)?];
    if !title.iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    // Two bytes after the title, the spawn id of its owner: a player's pet
    // or familiar, named by the player. Never an NPC to keep. (ShowEQ's
    // petOwnerId.) In a day's capture this dropped 301 of 1,277 names, every
    // one a player's: custom-named pets (all 158 in the Guild Lobby), wards
    // named for their owner ("<player>`s ward"), a summoned merchant; no
    // world NPC.
    let owner = c + 8 + title.len() + 1 + 2;
    if body
        .get(owner..owner + 4)
        .is_some_and(|w| w != [0, 0, 0, 0])
    {
        return None;
    }
    let title = String::from_utf8_lossy(title).into_owned();
    if owned(&title) || owned(&display_name(&spawn_name)) {
        return None;
    }
    // The tag: all '0' for a spawned NPC.
    let end = body.len();
    let tag = &body[end - 66..end - 50];
    if body[end - 50] != 0
        || !tag.iter().all(u8::is_ascii_alphanumeric)
        || tag.iter().any(|&b| b != b'0')
    {
        return None;
    }
    if body[end - 76] != 0 {
        return None;
    }
    let at = end - 95;
    let u = |o: usize| u32::from_le_bytes(body[at + o..at + o + 4].try_into().unwrap());
    let eighths = |w: u32| (((w & 0x7ffff) as i32) << 13 >> 13) as f32 / 8.0;
    let (z, y, x) = (eighths(u(0)), eighths(u(4)), eighths(u(8)));
    if [x, y, z].iter().any(|v| v.abs() > 30_000.0) {
        return None;
    }
    let name = display_name(&spawn_name);
    if name.len() < 2 {
        return None;
    }
    Some(Npc {
        name_key: name.to_lowercase(),
        name,
        spawn_name,
        title,
        class,
        level,
        zone: String::new(),
        zone_id: 0,
        x,
        y,
        z,
        heading: (u(12) & 0xfff) as u16,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn zone() -> Zone {
        Zone {
            short: "poknowledge".into(),
            long: "The Plane of Knowledge".into(),
            id: 202,
            base: "poknowledge".into(),
        }
    }

    /// A spawn shaped as the server sends one, with the parts read here.
    pub(crate) fn spawn(
        name: &str,
        npc: u8,
        class: u8,
        title: &str,
        tag: &[u8; 16],
        pos: (f32, f32, f32),
        heading: u32,
    ) -> Vec<u8> {
        let mut b = name.as_bytes().to_vec();
        b.push(0);
        b.extend(0x2d5du32.to_le_bytes());
        b.push(70); // level
        b.extend([0; 16]);
        b.push(npc); // +21
        b.extend([0; 13]);
        b.push(1); // +35: one u32 follows
        b.extend(1u32.to_le_bytes());
        b.extend([0; 53]);
        b.push(class);
        b.extend([0, 0, 0, 0, 100, 0, 0]);
        b.extend(title.as_bytes());
        b.push(0);
        b.extend([0; 200]);
        // Upper bits set, as the server's often are: they are not position.
        let eighths = |v: f32| ((v * 8.0).round() as i32 as u32 & 0x7ffff) | 0xc000_0000;
        for w in [
            eighths(pos.2),
            eighths(pos.1),
            eighths(pos.0),
            heading | 0xbc00_0000,
        ] {
            b.extend(w.to_le_bytes());
        }
        b.extend([0; 13]);
        b.extend(tag);
        b.push(0);
        b.extend([0xff; 49]);
        b
    }

    pub(crate) const SPAWNED: &[u8; 16] = b"0000000000000000";

    #[test]
    fn an_npc_sitting_or_kneeling_is_read_and_an_aura_is_not() {
        let name = "#Orrin_the_Cold00";
        let stance = name.len() + 1 + 36 + 4 + 53 + 5;
        for (state, read) in [
            (100, true),
            (110, true),
            (111, true),
            (115, true),
            (0, false),
        ] {
            let mut b = spawn(name, 1, 1, "Quests", SPAWNED, (1.0, 2.0, 3.0), 0);
            assert_eq!(b[stance], 100, "the fixture's stance byte moved");
            b[stance] = state;
            assert_eq!(read_npc(&b).is_some(), read, "stance {state}");
        }
    }

    #[test]
    fn reads_where_an_npc_stands() {
        let b = spawn(
            "#Channeler_Olaemos00",
            1,
            41,
            "Wizard Spells 1-25",
            SPAWNED,
            (33.75, -434.125, -21.625),
            1462,
        );
        let n = parse_npc(&b, &zone()).unwrap();
        assert_eq!(
            (
                n.name.as_str(),
                n.name_key.as_str(),
                n.title.as_str(),
                n.class,
                n.level
            ),
            (
                "Channeler Olaemos",
                "channeler olaemos",
                "Wizard Spells 1-25",
                41,
                70
            )
        );
        assert_eq!((n.x, n.y, n.z, n.heading), (33.75, -434.125, -21.625, 1462));
        assert_eq!(n.key(), "poknowledge/channeler olaemos/34/-434");
    }

    #[test]
    fn a_spawn_with_an_owner_is_not_kept() {
        // A pet its player named, with no title to say so: only the owner's
        // spawn id, two bytes after the title, gives it away.
        let mut b = spawn("Orrinpet00", 1, 1, "", SPAWNED, (1.0, 1.0, 1.0), 0);
        assert!(parse_npc(&b, &zone()).is_some());
        let title = b
            .windows(7)
            .position(|w| w == [0, 0, 0, 0, 100, 0, 0])
            .unwrap()
            + 7;
        b[title + 1 + 2..title + 1 + 6].copy_from_slice(&0x2efeu32.to_le_bytes());
        assert!(parse_npc(&b, &zone()).is_none());
    }

    #[test]
    fn players_and_what_they_own_are_not_kept() {
        let z = zone();
        // Owned twice over, and a ward: both named for a player.
        assert!(owned("Orrin`s familiar00`s Mount"));
        assert!(owned("Orrin`s ward"));
        assert!(!owned("Brell`s Blessing of Earth"));
        assert!(parse_npc(
            &spawn(
                "Orrin`s_familiar00`s_Mount00",
                1,
                1,
                "",
                SPAWNED,
                (1.0, 1.0, 1.0),
                0
            ),
            &z
        )
        .is_none());
        assert!(parse_npc(
            &spawn("Somebody", 0, 1, "", SPAWNED, (0.0, 0.0, 0.0), 0),
            &z
        )
        .is_none());
        assert!(parse_npc(
            &spawn(
                "Gektik00",
                1,
                1,
                "Somebody's Pet",
                SPAWNED,
                (1.0, 1.0, 1.0),
                0
            ),
            &z
        )
        .is_none());
        assert!(parse_npc(
            &spawn(
                "Duranga00",
                1,
                1,
                "Somebody`s Warder",
                SPAWNED,
                (1.0, 1.0, 1.0),
                0
            ),
            &z
        )
        .is_none());
        assert!(parse_npc(
            &spawn("Aussa`s_Mount00", 1, 1, "", SPAWNED, (1.0, 1.0, 1.0), 0),
            &z
        )
        .is_none());
        assert!(parse_npc(
            &spawn("Dansnecro`s_pet00", 1, 1, "", SPAWNED, (1.0, 1.0, 1.0), 0),
            &z
        )
        .is_none());
        assert!(parse_npc(
            &spawn(
                "Cralrar520884",
                1,
                2,
                "Somebody's Mercenary",
                SPAWNED,
                (1.0, 1.0, 1.0),
                0
            ),
            &z
        )
        .is_none());
        // A guild's placed merchant, and anything in a guild hall.
        assert!(parse_npc(
            &spawn(
                "General_Supply_Merchant00",
                1,
                41,
                "General Supplies",
                b"VriZ06e0002vFm00",
                (1.0, 1.0, 1.0),
                0
            ),
            &z
        )
        .is_none());
        let hall = Zone {
            short: "guildhalllrg_int".into(),
            long: "Palatial Guild Hall".into(),
            id: 345,
            base: "guildhalllrg".into(),
        };
        assert!(parse_npc(
            &spawn("a_banker00", 1, 40, "Banker", SPAWNED, (1.0, 1.0, 1.0), 0),
            &hall
        )
        .is_none());
        // A title with an apostrophe that is not an owner's stays.
        let n = parse_npc(
            &spawn(
                "Keliss_Arden00",
                1,
                41,
                "Hero's Forge Merchant",
                SPAWNED,
                (1.0, 1.0, 1.0),
                0,
            ),
            &z,
        )
        .unwrap();
        assert_eq!(n.title, "Hero's Forge Merchant");
    }

    #[test]
    fn spawns_sent_before_the_zone_in_are_placed_in_its_zone() {
        let flow = Flow {
            src: "10.0.0.2:1591".parse().unwrap(),
            dst: "10.0.0.1:51180".parse().unwrap(),
        };
        let msg = |session, body: Vec<u8>| AppPacket {
            flow,
            session,
            ts: 1.0,
            opcode: 0,
            body,
        };
        let mut zin =
            b"poknowledge\0The Plane of Knowledge\0\0\0poknowledge\0\0\x02\0\0\0".to_vec();
        zin.extend(202u16.to_le_bytes());
        zin.resize(343, 0);
        let rat = spawn("a_rat00", 1, 1, "", SPAWNED, (1.0, 2.0, 3.0), 0);
        let mut p = Placer::default();
        assert!(
            p.feed(&msg(3, rat.clone())).is_empty(),
            "held until the zone is known"
        );
        let placed = p.feed(&msg(3, zin.clone()));
        assert_eq!(placed.len(), 1);
        assert_eq!(
            (placed[0].0.zone.as_str(), placed[0].0.zone_id),
            ("poknowledge", 202)
        );
        // A respawn after the zone-in is placed at once.
        assert_eq!(p.feed(&msg(3, rat.clone())).len(), 1);
        // The next session's spawns wait for its own zone-in.
        assert!(p.feed(&msg(4, rat)).is_empty());
        // A zone whose spawns read as the old layout reads is refused.
        let stale = spawn("a_rat00", 1, 1, "", SPAWNED, (5.0, 0.0, 0.0), 0);
        for _ in 0..5 {
            p.feed(&msg(5, stale.clone()));
        }
        assert!(p.feed(&msg(5, zin.clone())).is_empty());
        assert!(p.feed(&msg(5, stale)).is_empty());
    }

    #[test]
    fn reads_a_zone_in() {
        let mut b = b"poknowledge\0The Plane of Knowledge\0\0\0poknowledge\0\0\x02\0\0\0".to_vec();
        b.extend(202u16.to_le_bytes());
        b.resize(343, 0);
        assert_eq!(parse_zone(&b), Some(zone()));
        assert!(parse_zone(&b[..100]).is_none());
        // An instance names the zone it copies.
        let mut m =
            b"polove_mission\0Plane of Love: Queen of Thorns\0\0\0polove\0\0\x01\0\0\0".to_vec();
        m.extend(2271u16.to_le_bytes());
        m.resize(349, 0);
        let z = parse_zone(&m).unwrap();
        assert_eq!(
            (z.id, z.short.as_str(), z.base.as_str(), z.long.as_str()),
            (
                2271,
                "polove_mission",
                "polove",
                "Plane of Love: Queen of Thorns"
            )
        );
        assert!(parse_zone(b"Hello\0World\0again\0\0\0\0\0\0\x01\0").is_none());
        // Cut anywhere, a zone-in or a spawn is refused, never a panic.
        for cut in 0..b.len() {
            let _ = parse_zone(&b[..cut]);
        }
        let sp = spawn("a_rat00", 1, 1, "", SPAWNED, (1.0, 2.0, 3.0), 0);
        for cut in 0..sp.len() {
            let _ = parse_npc(&sp[..cut], &zone());
        }
    }

    #[test]
    fn a_spawn_counts_once_at_its_level() {
        let at = |name: &str, level: u8, x: f32| Npc {
            spawn_name: format!("{}01", name.replace(' ', "_")),
            name: name.into(),
            name_key: name.into(),
            title: String::new(),
            class: 1,
            level,
            zone: "polove".into(),
            zone_id: 888,
            x,
            y: 0.0,
            z: 0.0,
            heading: 0,
        };
        let placed = vec![
            (at("a hungry flower", 127, 10.0), 1.0),
            // The same spawn listed again by a second client.
            (at("a hungry flower", 127, 10.0), 2.0),
            (at("a hungry flower", 128, 50.0), 3.0),
            (at("a hungry flower", 127, 90.0), 4.0),
        ];
        let keys: Vec<String> = levels(&placed).iter().map(|(l, _)| l.key()).collect();
        assert_eq!(
            keys,
            [
                "polove/a hungry flower/127",
                "polove/a hungry flower/128",
                "polove/a hungry flower/127"
            ]
        );
    }
}
