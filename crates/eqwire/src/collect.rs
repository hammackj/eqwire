//! What `eqwire collect` keeps from a capture: every record the store
//! takes, built from the capture's application packets.
//!
//! Items and recipes for both games, and tasks for EverQuest; for both,
//! zones, where task steps were done, AA ranks, kills that counted for a
//! task step and where those creatures spawn, doors and zone points, where
//! zone lines were crossed, NPCs that teleport, NPC levels, NPCs, and the
//! event calendar. Legends' messages are first put the way EverQuest sends
//! them ([`legends`]), and read by the same code.
//! A capture also holds guild rosters, messages of the day and other
//! players' names; none of that is collected.

use crate::stream::AppPacket;
use crate::{
    aa, calendar, consider, door, fields, item, legends, recipe, spawn, task, taskkill, taskloc,
    teleport, zoneline,
};
use anyhow::Result;
use eqwire_store::Record;
use serde_json::Value as Json;
use std::collections::{BTreeMap, HashSet};

/// The creatures (by `npc_key`) that counted for a task step in records
/// stored before: the store's `(kind, key)` pairs, as [`eqwire_store::Store::keys`]
/// gives them. Their spawn spots are kept from any later capture too.
pub fn counted_npcs(keys: impl IntoIterator<Item = (String, String)>) -> HashSet<String> {
    keys.into_iter()
        .filter(|(kind, _)| kind == "taskkill")
        .filter_map(|(_, key)| key.split('/').nth(2).map(str::to_string))
        .collect()
}

/// Every record in `packets`, one capture's worth, for `game` (`eq` or
/// `eql`). `counted` names creatures already known to count for a task
/// step (see [`counted_npcs`]), whose spawn spots are kept alongside those
/// of creatures counted in this capture.
pub fn records(
    packets: &[AppPacket],
    game: &str,
    counted: &HashSet<String>,
) -> Result<Vec<Record>> {
    let mut records: Vec<Record> = Vec::new();
    let layout = if game == "eql" {
        fields::Layout::Legends
    } else {
        fields::Layout::Eq
    };
    let record =
        |kind: &str, key: String, name: String, data: Json, raw, layout: &str, ts: f64| Record {
            kind: kind.into(),
            game: game.to_string(),
            key,
            name,
            data,
            raw,
            layout: layout.into(),
            complete: true,
            seen_at: ts as i64,
        };
    // Components arrive in a message of their own; attached to their
    // recipe's records once the whole capture is read.
    let mut parts = BTreeMap::new();
    for p in packets {
        if let Some(found) = recipe::parse_parts(&p.body) {
            parts.insert(found.recipe, found.parts);
        }
    }
    // A task's steps come in messages of their own, too.
    let mut tasks = BTreeMap::new();
    let mut task_seen = BTreeMap::new();
    for p in packets {
        if let Some(fed) = task::feed(&mut tasks, &p.body) {
            task_seen.insert(fed.task, p.ts);
        }
    }
    // Tasks are read the way EverQuest sends them; Legends' have not
    // been seen, so none are kept for it yet.
    if game != "eq" {
        tasks.clear();
    }
    // Everything else is read as EverQuest sends it; Legends' messages are
    // put that way first.
    let translated;
    let packets_eq: &[AppPacket] = if game == "eql" {
        translated = legends::all_to_eq(packets);
        &translated
    } else {
        packets
    };
    if game == "eq" || game == "eql" {
        let packets = packets_eq;
        for p in packets {
            if let Some(z) = spawn::parse_zone(&p.body) {
                records.push(record(
                    "zone",
                    z.id.to_string(),
                    z.short.clone(),
                    serde_json::to_value(&z)?,
                    Some(p.body.clone()),
                    spawn::ZONE_LAYOUT,
                    p.ts,
                ));
            }
        }
        // Where task steps were done: a place in a zone, never who.
        for (loc, ts) in taskloc::find(packets) {
            records.push(record(
                "taskloc",
                loc.key(),
                loc.name(),
                serde_json::to_value(&loc)?,
                None,
                taskloc::LAYOUT,
                ts,
            ));
        }
        // AA ranks: what each is, never who has it.
        for p in packets.iter().filter(|p| p.opcode == aa::AA) {
            if let Some(r) = aa::parse(p) {
                records.push(record(
                    "aa",
                    r.id.to_string(),
                    format!("AA {} rank {}", r.name_sid, r.rank),
                    serde_json::to_value(&r)?,
                    Some(p.body.clone()),
                    aa::LAYOUT,
                    p.ts,
                ));
            }
        }
        // Kills that counted for a task step, and where the creatures
        // that counted (here or in any capture stored before) spawn.
        let mut wanted = counted.clone();
        for (k, ts) in taskkill::kills(packets) {
            wanted.insert(k.npc_key.clone());
            records.push(record(
                "taskkill",
                k.key(),
                k.name(),
                serde_json::to_value(&k)?,
                None,
                taskkill::KILL_LAYOUT,
                ts,
            ));
        }
        for (s, ts) in taskkill::spots(packets, &wanted) {
            records.push(record(
                "npcspot",
                s.key(),
                s.name(),
                serde_json::to_value(&s)?,
                None,
                taskkill::SPOT_LAYOUT,
                ts,
            ));
        }
        // Doors, and where zone points lead: how zones connect.
        let (doors, points) = door::doors_and_points(packets);
        for (d, ts) in &doors {
            records.push(record(
                "door",
                d.key(),
                d.name(),
                serde_json::to_value(d)?,
                None,
                door::DOOR_LAYOUT,
                *ts,
            ));
        }
        for (pt, ts) in &points {
            records.push(record(
                "zonepoint",
                pt.key(),
                pt.name(),
                serde_json::to_value(pt)?,
                None,
                door::POINT_LAYOUT,
                *ts,
            ));
        }
        // Where walk-through zone lines were crossed.
        for (l, ts) in zoneline::lines(packets, &points) {
            records.push(record(
                "zoneline",
                l.key(),
                l.name(),
                serde_json::to_value(&l)?,
                None,
                zoneline::LAYOUT,
                ts,
            ));
        }
        // NPCs that send you to another zone.
        for (t, ts) in teleport::teleports(packets) {
            records.push(record(
                "teleport",
                t.key(),
                t.name(),
                serde_json::to_value(&t)?,
                None,
                teleport::LAYOUT,
                ts,
            ));
        }
        // The event calendar: each login sends it whole, so the last of
        // each is kept, once.
        let mut events: BTreeMap<u32, (calendar::Event, f64)> = BTreeMap::new();
        let mut entries: BTreeMap<u32, (calendar::Entry, f64)> = BTreeMap::new();
        for p in packets {
            match p.opcode {
                calendar::EVENTS => {
                    for e in calendar::parse_events(&p.body).unwrap_or_default() {
                        events.insert(e.id, (e, p.ts));
                    }
                }
                calendar::SCHEDULE => {
                    for e in calendar::parse_schedule(&p.body).map_or_else(Vec::new, |s| s.1) {
                        entries.insert(e.id, (e, p.ts));
                    }
                }
                _ => {}
            }
        }
        for (e, ts) in events.values() {
            records.push(record(
                "event",
                e.key(),
                e.name.clone(),
                serde_json::to_value(e)?,
                None,
                calendar::EVENT_LAYOUT,
                *ts,
            ));
        }
        for (mut e, ts) in entries.into_values() {
            e.name = events.get(&e.event).map(|(ev, _)| ev.name.clone());
            records.push(record(
                "calendar",
                e.key(),
                e.name(),
                serde_json::to_value(&e)?,
                None,
                calendar::CALENDAR_LAYOUT,
                ts,
            ));
        }
        // Whether a considered NPC was rare: where it spawned, never who asked.
        for (c, ts) in consider::find(packets) {
            records.push(record(
                "npccon",
                c.key(),
                c.name(),
                serde_json::to_value(&c)?,
                None,
                consider::LAYOUT,
                ts,
            ));
        }
        let mut placer = spawn::Placer::default();
        let placed: Vec<_> = packets.iter().flat_map(|p| placer.feed(p)).collect();
        // Each creature's levels, so a page can give its range.
        for (l, ts) in spawn::levels(&placed) {
            records.push(record(
                "npclevel",
                l.key(),
                l.name(),
                serde_json::to_value(&l)?,
                None,
                spawn::LEVEL_LAYOUT,
                ts,
            ));
        }
        for (n, ts) in placed {
            records.push(record(
                "npc",
                n.key(),
                n.name.clone(),
                serde_json::to_value(&n)?,
                None,
                spawn::LAYOUT,
                ts,
            ));
        }
    }
    for (id, b) in &tasks {
        if let Some((t, raw)) = b.task() {
            records.push(record(
                "task",
                id.to_string(),
                t.title.clone(),
                serde_json::to_value(&t)?,
                Some(raw),
                task::LAYOUT,
                task_seen[id],
            ));
        }
    }
    for p in packets {
        if task::parse_description(&p.body).is_some() || task::parse_step(&p.body).is_some() {
            continue;
        }
        if let Some(mut r) = recipe::parse(&p.body) {
            if let Some(found) = parts.get(&r.id) {
                r.parts = found.clone();
            }
            records.push(record(
                "recipe",
                r.id.to_string(),
                r.name.clone(),
                serde_json::to_value(&r)?,
                Some(p.body.clone()),
                recipe::LAYOUT,
                p.ts,
            ));
            continue;
        }
        records.extend(item::find_as(&p.body, layout).into_iter().map(|i| Record {
            kind: "item".into(),
            game: game.to_string(),
            key: i.id().to_string(),
            name: i.name().to_string(),
            data: serde_json::to_value(i.named()).unwrap_or(Json::Null),
            raw: Some(p.body[i.start..i.end].to_vec()),
            layout: i.layout.name().into(),
            complete: i.complete,
            seen_at: p.ts as i64,
        }));
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aa::tests::rank_bytes;
    use crate::door::tests::{door, points, zone_in};
    use crate::door::{DOORS, ZONE_POINTS};
    use crate::fields::Layout;
    use crate::item::tests::encode_as;
    use crate::item::Value;
    use crate::movement::{DEATH, SPAWNS};
    use crate::spawn::tests::{spawn as spawn_body, SPAWNED};
    use crate::stream::Flow;
    use crate::task::tests::description;
    use crate::taskloc::COMPLETED;
    use std::net::{Ipv4Addr, SocketAddrV4};

    // Every name, zone and number here is made up.
    const TASK: u32 = 50123;
    const ZONE: u16 = 777;
    const OTHER: u16 = 0x1234;

    /// Server to client, on one session.
    fn packet(session: u32, opcode: u16, body: Vec<u8>, ts: f64) -> AppPacket {
        AppPacket {
            flow: Flow {
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 9000),
                dst: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40001),
            },
            session,
            ts,
            opcode,
            body,
        }
    }

    /// A spawn message: an NPC (`npc` 1) or a player (0), with its spawn
    /// id and level.
    fn spawn(
        name: &str,
        id: u16,
        level: u8,
        npc: u8,
        title: &str,
        pos: (f32, f32, f32),
    ) -> Vec<u8> {
        let mut b = spawn_body(name, npc, 1, title, SPAWNED, pos, 256);
        let e = name.len() + 1;
        b[e..e + 2].copy_from_slice(&id.to_le_bytes());
        b[e + 4] = level;
        b
    }

    fn death(id: u16) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        b[0..4].copy_from_slice(&(id as u32).to_le_bytes());
        b
    }

    /// A task step's message with `done` so far.
    fn step(index: u32, kind: u32, target: &str, text: &str, done: u32) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [3u32, 2, TASK, index, 0, kind] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b.extend(target.as_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes()); // no item
        b.extend(4u32.to_le_bytes()); // how many
        b.extend(2u32.to_le_bytes());
        b.extend(b"-1");
        b.extend(1u32.to_le_bytes());
        b.extend(b"0");
        b.extend(0u32.to_le_bytes());
        b.extend(ZONE.to_string().as_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes());
        b.extend(text.as_bytes());
        b.push(0);
        b.extend(done.to_le_bytes());
        b.push(1);
        b.extend(ZONE.to_string().as_bytes());
        b.push(0);
        b
    }

    fn completed(index: u32) -> Vec<u8> {
        [3, 2, TASK, index, 1, 1, 1]
            .iter()
            .flat_map(|v: &u32| v.to_le_bytes())
            .collect()
    }

    fn recipe_listing(id: u32, name: &str) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [12u32, 0x0001_0444, 2, id, 120] {
            b.extend(v.to_le_bytes());
        }
        let mut n = name.as_bytes().to_vec();
        n.resize(64, 0);
        b.extend(n);
        b
    }

    fn recipe_parts(id: u32, parts: &[(u32, &str)]) -> Vec<u8> {
        let mut b = id.to_be_bytes().to_vec();
        for i in 0..10 {
            match parts.get(i) {
                Some((id, name)) => {
                    b.extend(id.to_be_bytes());
                    b.extend(500u32.to_be_bytes());
                    b.extend(name.as_bytes());
                    b.push(0);
                }
                None => b.extend(0u32.to_be_bytes()),
            }
        }
        b.extend(75u32.to_be_bytes());
        b
    }

    fn item(layout: Layout, id: i64, name: &str) -> Vec<u8> {
        let mut b = vec![0xaa; 40];
        b.extend(encode_as(
            layout,
            &[
                ("name", Value::Text(name.into())),
                ("lore", Value::Text(name.into())),
                ("idfile", Value::Int(63)),
                ("id", Value::Int(id)),
                ("weight", Value::Int(2)),
                ("icon", Value::Int(639)),
                ("ac", Value::Int(3)),
            ],
        ));
        b
    }

    /// One zone visit with something of every kind in it.
    fn visit() -> Vec<AppPacket> {
        let mut doors = door("OBJ_PORTAL_SWITCH", 12, [50.0, 60.0, 1.0, 0.0], 57, 4);
        doors.extend(door("OBJ_INTDOOR", 13, [5.0, 6.0, 1.0, 0.0], 27, -1));
        let s = SPAWNS[0];
        let mut ps = vec![
            // The zone's spawns, before its zone-in.
            packet(
                1,
                s,
                spawn("a_meadow_sprite01", 40, 12, 1, "", (100.0, 200.0, 3.0)),
                1.0,
            ),
            packet(
                1,
                s,
                spawn("a_meadow_sprite02", 41, 13, 1, "", (-30.0, 45.0, 3.0)),
                1.0,
            ),
            // A player, and a player's pet: neither is the world's.
            packet(
                1,
                s,
                spawn("Brannoc", 43, 50, 0, "", (11.0, 21.0, 0.0)),
                1.0,
            ),
            packet(
                1,
                s,
                spawn("Gobaner00", 44, 40, 1, "Brannoc's Pet", (12.0, 22.0, 0.0)),
                1.0,
            ),
            packet(
                1,
                OTHER,
                zone_in("meadowvale", "Meadowvale Glade", ZONE),
                2.0,
            ),
            // Sent after the zone-in, as one coming into range is.
            packet(
                1,
                s,
                spawn(
                    "Sage_Quillon00",
                    42,
                    60,
                    1,
                    "Lore Keeper",
                    (10.0, 20.0, 0.0),
                ),
                2.2,
            ),
            packet(
                1,
                ZONE_POINTS,
                points(&[(4, 778, [1.0, 2.0, 3.0, 999.0])]),
                2.5,
            ),
            packet(1, DOORS, doors, 2.6),
            packet(1, crate::aa::AA, rank_bytes(&[[181, 25, 0, 0, 0, 1]]), 3.0),
            packet(
                1,
                OTHER,
                description(
                    TASK,
                    "Sprite Trouble",
                    "Thin out the sprites.",
                    500,
                    (10, 20),
                ),
                4.0,
            ),
            packet(
                1,
                OTHER,
                step(0, 2, "meadow sprites", "Hunt meadow sprites", 0),
                4.1,
            ),
            packet(
                1,
                OTHER,
                step(1, 4, "Sage Quillon", "Speak with Sage Quillon", 0),
                4.2,
            ),
            // The second sprite considered: a rare one.
            packet(
                1,
                consider::CONSIDER,
                {
                    let mut b = vec![0u8; 32];
                    b[4] = 41;
                    b[20] = 1;
                    b
                },
                8.0,
            ),
            // The player dies, then the sprite: only the sprite counts.
            packet(1, DEATH, death(43), 9.0),
            packet(1, DEATH, death(40), 9.8),
            packet(
                1,
                OTHER,
                step(0, 2, "meadow sprites", "Hunt meadow sprites", 1),
                10.0,
            ),
            packet(1, COMPLETED, completed(1), 20.0),
            packet(1, OTHER, recipe_listing(4321, "Sprite Wing Tonic"), 30.0),
            packet(
                1,
                OTHER,
                recipe_parts(
                    4321,
                    &[
                        (9001, "Sprite Wing"),
                        (9001, "Sprite Wing"),
                        (9002, "Water Flask"),
                    ],
                ),
                31.0,
            ),
            packet(1, OTHER, item(Layout::Eq, 9001, "Sprite Wing"), 32.0),
        ];
        ps.sort_by(|a, b| a.ts.total_cmp(&b.ts));
        ps
    }

    fn keys(rs: &[Record]) -> Vec<(&str, &str)> {
        rs.iter()
            .map(|r| (r.kind.as_str(), r.key.as_str()))
            .collect()
    }

    fn of<'a>(rs: &'a [Record], kind: &str) -> Vec<&'a Record> {
        rs.iter().filter(|r| r.kind == kind).collect()
    }

    #[test]
    fn a_visit_gives_a_record_of_every_kind() {
        let rs = records(&visit(), "eq", &HashSet::new()).unwrap();
        assert_eq!(
            keys(&rs),
            [
                ("zone", "777"),
                ("taskloc", "50123/2/777/10/20"),
                ("aa", "900"),
                ("taskkill", "50123/1/a meadow sprite/100/200"),
                ("npcspot", "meadowvale/a meadow sprite/seen/-30/50"),
                ("npcspot", "meadowvale/a meadow sprite/seen/110/210"),
                ("door", "meadowvale/12"),
                ("door", "meadowvale/13"),
                ("zonepoint", "meadowvale/4"),
                ("npccon", "meadowvale/a meadow sprite/-30/45/rare"),
                ("npclevel", "meadowvale/a meadow sprite/12"),
                ("npclevel", "meadowvale/a meadow sprite/13"),
                ("npclevel", "meadowvale/sage quillon/60"),
                ("npc", "meadowvale/a meadow sprite/100/200"),
                ("npc", "meadowvale/a meadow sprite/-30/45"),
                ("npc", "meadowvale/sage quillon/10/20"),
                ("task", "50123"),
                ("recipe", "4321"),
                ("item", "9001"),
            ]
        );
        for r in &rs {
            assert_eq!(r.game, "eq");
            assert!(r.complete, "{} {}", r.kind, r.key);
            let layout = match r.kind.as_str() {
                "zone" => spawn::ZONE_LAYOUT,
                "taskloc" => taskloc::LAYOUT,
                "aa" => aa::LAYOUT,
                "taskkill" => taskkill::KILL_LAYOUT,
                "npcspot" => taskkill::SPOT_LAYOUT,
                "door" => door::DOOR_LAYOUT,
                "zonepoint" => door::POINT_LAYOUT,
                "npccon" => consider::LAYOUT,
                "npclevel" => spawn::LEVEL_LAYOUT,
                "npc" => spawn::LAYOUT,
                "task" => task::LAYOUT,
                "recipe" => recipe::LAYOUT,
                "item" => Layout::Eq.name(),
                k => panic!("unexpected kind {k}"),
            };
            assert_eq!(r.layout, layout, "{}", r.kind);
            // Raw bytes only where there is one message to keep.
            let raw = matches!(r.kind.as_str(), "zone" | "aa" | "task" | "recipe" | "item");
            assert_eq!(r.raw.is_some(), raw, "{} raw", r.kind);
        }
        let loc = of(&rs, "taskloc")[0];
        assert_eq!(loc.name, "Sprite Trouble: Speak with Sage Quillon");
        assert_eq!(loc.data["from"], "npc");
        assert_eq!(loc.data["type_name"], "speak with");
        assert!(loc.data.get("heading").is_none(), "an NPC's place has none");
        assert_eq!(loc.seen_at, 20);
        let kill = of(&rs, "taskkill")[0];
        assert_eq!(kill.name, "Sprite Trouble: a meadow sprite");
        assert_eq!((kill.data["level"].as_u64(), kill.seen_at), (Some(12), 10));
        let aa = of(&rs, "aa")[0];
        assert_eq!(aa.name, "AA 898 rank 3");
        let zone = of(&rs, "zone")[0];
        assert_eq!(
            (zone.name.as_str(), zone.data["name"].as_str()),
            ("meadowvale", Some("Meadowvale Glade"))
        );
        let portal = of(&rs, "door")[0];
        assert_eq!(
            (
                portal.data["point"].as_u64(),
                portal.data["to_zone_id"].as_u64()
            ),
            (Some(4), Some(778))
        );
        // Spawns sent before the zone-in are kept with when they came.
        let npcs = of(&rs, "npc");
        assert_eq!(
            npcs.iter().map(|r| r.seen_at).collect::<Vec<_>>(),
            [1, 1, 2]
        );
        assert_eq!(npcs[2].data["title"], "Lore Keeper");
        let item = of(&rs, "item")[0];
        assert_eq!((item.name.as_str(), item.seen_at), ("Sprite Wing", 32));
        assert_eq!(
            item.raw.as_deref(),
            Some(&visit().last().unwrap().body[40..])
        );
    }

    #[test]
    fn players_and_their_pets_leave_no_record() {
        let rs = records(&visit(), "eq", &HashSet::new()).unwrap();
        for r in &rs {
            let text = format!("{} {} {}", r.key, r.name, r.data).to_lowercase();
            for who in ["brannoc", "gobaner"] {
                assert!(!text.contains(who), "{who} in {} {}", r.kind, r.key);
            }
        }
        // Even when a player's name is (somehow) wanted, nothing places it.
        let wanted = HashSet::from(["brannoc".to_string(), "gobaner".to_string()]);
        let again = records(&visit(), "eq", &wanted).unwrap();
        assert_eq!(keys(&again), keys(&rs));
    }

    #[test]
    fn a_guild_halls_npcs_and_doors_are_not_kept() {
        let s = SPAWNS[0];
        let ps = vec![
            packet(
                2,
                s,
                spawn("Hall_Banker00", 50, 70, 1, "Banker", (1.0, 2.0, 3.0)),
                1.0,
            ),
            packet(2, OTHER, zone_in("guildhall", "Guild Hall", 345), 2.0),
            packet(
                2,
                s,
                spawn("Hall_Merchant00", 51, 70, 1, "Merchant", (4.0, 5.0, 6.0)),
                2.5,
            ),
            packet(
                2,
                DOORS,
                door("OBJ_HALLDOOR", 3, [1.0, 1.0, 1.0, 0.0], 57, 1),
                3.0,
            ),
            packet(2, ZONE_POINTS, points(&[(1, 202, [0.0; 4])]), 3.0),
        ];
        let wanted = HashSet::from(["hall banker".to_string(), "hall merchant".to_string()]);
        let rs = records(&ps, "eq", &wanted).unwrap();
        // The zone itself is the game's; what stands in it is the guild's.
        assert_eq!(keys(&rs), [("zone", "345")]);
    }

    #[test]
    fn everquest_s_opcodes_mean_nothing_in_legends() {
        // An EverQuest visit read as Legends: only its items and recipes,
        // which both games carry alike.
        let mut ps = visit();
        ps.push(packet(
            1,
            OTHER,
            item(Layout::Legends, 9100, "Sprite Dust"),
            40.0,
        ));
        let rs = records(&ps, "eql", &HashSet::new()).unwrap();
        let kinds: HashSet<&str> = rs.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(kinds, HashSet::from(["recipe", "item"]));
        assert!(rs.iter().all(|r| r.game == "eql"));
        let dust: Vec<_> = rs.iter().filter(|r| r.key == "9100").collect();
        assert_eq!(dust.len(), 1);
        assert_eq!(dust[0].layout, Layout::Legends.name());
    }

    #[test]
    fn creatures_counted_before_keep_their_spots() {
        let wanted = HashSet::from(["sage quillon".to_string()]);
        let rs = records(&visit(), "eq", &wanted).unwrap();
        let spots: Vec<_> = of(&rs, "npcspot").iter().map(|r| r.key.as_str()).collect();
        assert_eq!(
            spots,
            [
                "meadowvale/a meadow sprite/seen/-30/50",
                "meadowvale/a meadow sprite/seen/110/210",
                "meadowvale/sage quillon/seen/10/30",
            ]
        );
    }

    #[test]
    fn counted_npcs_come_from_taskkill_keys_only() {
        let keys = [
            ("taskkill", "50123/1/a meadow sprite/100/200"),
            ("taskkill", "50123/1/a meadow sprite/-4/9"),
            ("taskkill", "50124/2/a stone golem/0/0"),
            // Too short to name a creature.
            ("taskkill", "50123/1"),
            ("npc", "meadowvale/a field mouse/1/2"),
            ("npcspot", "meadowvale/a field mouse/seen/10/10"),
        ];
        let got = counted_npcs(keys.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        assert_eq!(
            got,
            HashSet::from(["a meadow sprite".to_string(), "a stone golem".to_string()])
        );
        assert!(counted_npcs(Vec::new()).is_empty());
    }

    #[test]
    fn a_task_needs_its_description() {
        let steps = vec![
            packet(
                1,
                OTHER,
                step(0, 2, "meadow sprites", "Hunt meadow sprites", 0),
                1.0,
            ),
            packet(
                1,
                OTHER,
                step(1, 4, "Sage Quillon", "Speak with Sage Quillon", 0),
                2.0,
            ),
        ];
        assert!(records(&steps, "eq", &HashSet::new()).unwrap().is_empty());
        let desc = description(TASK, "Sprite Trouble", "Thin out the sprites.", 0, (1, 5));
        let mut ps = steps.clone();
        ps.insert(0, packet(1, OTHER, desc.clone(), 0.5));
        let rs = records(&ps, "eq", &HashSet::new()).unwrap();
        assert_eq!(keys(&rs), [("task", "50123")]);
        let t = rs[0].clone();
        // Seen when its last message came; its raw copy is every message,
        // each after its length, the description first.
        assert_eq!(t.seen_at, 2);
        let raw = t.raw.unwrap();
        let n = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        assert_eq!(&raw[4..4 + n], desc.as_slice());
        let total: usize = ps.iter().map(|p| 4 + p.body.len()).sum();
        assert_eq!(raw.len(), total);
        assert_eq!(t.data["steps"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn a_recipes_parts_join_it_and_alone_are_nothing() {
        let parts = packet(1, OTHER, recipe_parts(4321, &[(9002, "Water Flask")]), 1.0);
        assert!(records(std::slice::from_ref(&parts), "eq", &HashSet::new())
            .unwrap()
            .is_empty());
        // Parts arriving after the listing still join it.
        let listing = packet(1, OTHER, recipe_listing(4321, "Sprite Wing Tonic"), 0.5);
        let other = packet(1, OTHER, recipe_listing(4322, "Sprite Wing Salve"), 0.6);
        let rs = records(&[listing, other, parts], "eq", &HashSet::new()).unwrap();
        assert_eq!(keys(&rs), [("recipe", "4321"), ("recipe", "4322")]);
        assert_eq!(rs[0].data["parts"][0]["name"], "Water Flask");
        assert!(rs[1].data.get("parts").is_none(), "no parts seen for it");
        assert_eq!(rs[0].raw.as_ref().map(Vec::len), Some(recipe::SIZE));
    }

    #[test]
    fn a_cut_off_item_is_kept_as_incomplete() {
        let mut b = item(Layout::Eq, 9001, "Sprite Wing");
        b.truncate(240);
        let rs = records(&[packet(1, OTHER, b, 1.0)], "eq", &HashSet::new()).unwrap();
        assert_eq!(keys(&rs), [("item", "9001")]);
        assert!(!rs[0].complete);
    }

    #[test]
    fn malformed_messages_make_no_records() {
        let mut zone = zone_in("meadowvale", "Meadowvale Glade", ZONE);
        zone.truncate(150);
        let mut aa = rank_bytes(&[[181, 25, 0, 0, 0, 1]]);
        aa.pop();
        let mut listing = recipe_listing(4321, "Sprite Wing Tonic");
        listing.pop();
        let mut doors = door("OBJ_INTDOOR", 13, [5.0, 6.0, 1.0, 0.0], 27, -1);
        doors.pop();
        let ps = vec![
            packet(1, OTHER, Vec::new(), 0.0),
            packet(1, OTHER, zone, 1.0),
            packet(1, crate::aa::AA, aa, 2.0),
            // A whole rank under another opcode is not one.
            packet(1, OTHER, rank_bytes(&[]), 2.5),
            packet(1, OTHER, listing, 3.0),
            packet(1, DOORS, doors, 4.0),
            packet(1, DEATH, death(40), 5.0),
            packet(1, COMPLETED, completed(0)[..20].to_vec(), 6.0),
            packet(1, OTHER, vec![0xff; 300], 7.0),
        ];
        assert!(records(&ps, "eq", &HashSet::new()).unwrap().is_empty());
        assert!(records(&[], "eq", &HashSet::new()).unwrap().is_empty());
    }

    #[test]
    fn the_calendar_is_kept_once_with_its_names() {
        use crate::calendar::tests::{events_bytes, schedule_bytes, FAIR};
        let events = events_bytes(&[(5026, "Snowfall Fair", 5026)]);
        let schedule = schedule_bytes(&[FAIR]);
        // Two logins, each sending both.
        let ps = vec![
            packet(1, crate::calendar::EVENTS, events.clone(), 1.0),
            packet(1, crate::calendar::SCHEDULE, schedule.clone(), 1.0),
            packet(2, crate::calendar::EVENTS, events, 9.0),
            packet(2, crate::calendar::SCHEDULE, schedule, 9.0),
        ];
        let got = records(&ps, "eq", &HashSet::new()).unwrap();
        let kinds: Vec<_> = got
            .iter()
            .map(|r| (r.kind.as_str(), r.key.as_str()))
            .collect();
        assert_eq!(kinds, [("event", "5026"), ("calendar", "1029")]);
        let entry = &got[1];
        assert_eq!(entry.name, "Snowfall Fair");
        assert_eq!(entry.data["name"], "Snowfall Fair");
        assert_eq!(entry.data["start"]["month"], 12);
        assert_eq!(entry.seen_at, 9, "the last login's");
        // Legends keeps none of it.
        assert!(records(&ps, "eql", &HashSet::new()).unwrap().is_empty());
    }
}
