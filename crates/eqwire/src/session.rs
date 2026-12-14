//! Reading a live stream one packet at a time, for `eqwire live`.
//!
//! [`crate::collect::records`] reads a whole capture at once, which lets it
//! look back and forward. A live reader cannot, so this keeps only what a
//! packet (with what came before it) settles: items, recipes and their
//! components, EverQuest's tasks, zones, and spawn points
//! ([`crate::movement::Pops`]). Everything else `collect` keeps is read from
//! the recording, when `eqwire live --record` is used, once it closes.
//!
//! Records are filed under the game given at the start: Legends' messages
//! are first put the way EverQuest sends them ([`crate::legends`]), and
//! items are read by that game's layout.

use crate::fields::Layout;
use crate::stream::{AppPacket, Flow};
use crate::{item, legends, movement, recipe, spawn, task};
use eqwire_store::Record;
use std::collections::{BTreeMap, HashMap, HashSet};

/// What has been read so far, and what is waiting to be built.
pub struct Session {
    game: &'static str,
    /// Which Legends client is sending, from its spawns (a patch
    /// renumbers every opcode); the newest until a spawn says.
    legends_client: legends::Client,
    pops: movement::Pops,
    /// Each recipe as last read, and the components that arrive in a
    /// message of their own; merged when both are here.
    recipes: HashMap<u32, (recipe::Recipe, Vec<u8>)>,
    parts: HashMap<u32, Vec<recipe::Part>>,
    /// Each task's messages so far, and those changed since the last
    /// [`Session::tick`]: a task is kept once per tick, with every step
    /// that came with it.
    tasks: BTreeMap<u32, task::Building>,
    tasks_changed: BTreeMap<u32, f64>,
    /// Conversations that carried something read: the game's.
    game_flows: HashSet<Flow>,
}

impl Session {
    /// A session filing under `game`: `eq` (EverQuest) or `eql`
    /// (EverQuest Legends).
    pub fn new(game: &'static str) -> Session {
        Session {
            game,
            legends_client: legends::CLIENTS[0],
            pops: movement::Pops::default(),
            recipes: HashMap::new(),
            parts: HashMap::new(),
            tasks: BTreeMap::new(),
            tasks_changed: BTreeMap::new(),
            game_flows: HashSet::new(),
        }
    }

    /// Whether `flow`'s conversation carried something this read.
    pub fn is_game(&self, flow: Flow) -> bool {
        self.game_flows.contains(&flow) || self.game_flows.contains(&flow.reverse())
    }

    fn record(&self, kind: &str, key: String, name: String, data: serde_json::Value) -> Record {
        Record {
            kind: kind.into(),
            game: self.game.into(),
            key,
            name,
            data,
            raw: None,
            layout: String::new(),
            complete: true,
            seen_at: 0,
        }
    }

    /// Read one packet, adding what it settles to `out`.
    pub fn read(&mut self, p: &AppPacket, out: &mut Vec<Record>) {
        let as_eq = if self.game == "eql" {
            if let Some(c) = legends::client_for(p) {
                self.legends_client = c;
            }
            legends::to_eq(p, &self.legends_client).map(std::borrow::Cow::Owned)
        } else {
            Some(std::borrow::Cow::Borrowed(p))
        };
        if let Some(q) = as_eq.as_deref() {
            if let Some(z) = spawn::parse_zone(&q.body) {
                out.push(Record {
                    raw: Some(q.body.clone()),
                    layout: spawn::ZONE_LAYOUT.into(),
                    seen_at: q.ts as i64,
                    ..self.record(
                        "zone",
                        z.id.to_string(),
                        z.short.clone(),
                        serde_json::to_value(&z).unwrap_or_default(),
                    )
                });
            }
            for (n, ts) in self.pops.feed(q) {
                out.push(Record {
                    layout: movement::POP_LAYOUT.into(),
                    seen_at: ts as i64,
                    ..self.record(
                        "npc",
                        n.key(),
                        n.name.clone(),
                        serde_json::to_value(&n).unwrap_or_default(),
                    )
                });
            }
        }
        if let Some(mut r) = recipe::parse(&p.body) {
            self.game_flows.insert(p.flow);
            if let Some(parts) = self.parts.get(&r.id) {
                r.parts = parts.clone();
            }
            self.recipes.insert(r.id, (r.clone(), p.body.clone()));
            out.push(self.recipe(&r, &p.body, p.ts));
            return;
        }
        // EverQuest's tasks; Legends' are not read live.
        if self.game == "eq" {
            if let Some(fed) = task::feed(&mut self.tasks, &p.body) {
                self.game_flows.insert(p.flow);
                self.tasks_changed.insert(fed.task, p.ts);
                return;
            }
        }
        if let Some(found) = recipe::parse_parts(&p.body) {
            self.game_flows.insert(p.flow);
            self.parts.insert(found.recipe, found.parts.clone());
            if let Some((mut r, raw)) = self.recipes.get(&found.recipe).cloned() {
                r.parts = found.parts;
                self.recipes.insert(r.id, (r.clone(), raw.clone()));
                out.push(self.recipe(&r, &raw, p.ts));
            }
            return;
        }
        let layout = if self.game == "eql" {
            Layout::Legends
        } else {
            Layout::Eq
        };
        let found = item::find_as(&p.body, layout);
        if !found.is_empty() {
            self.game_flows.insert(p.flow);
        }
        for i in found {
            out.push(Record {
                raw: Some(p.body[i.start..i.end].to_vec()),
                layout: i.layout.name().into(),
                complete: i.complete,
                seen_at: p.ts as i64,
                ..self.record(
                    "item",
                    i.id().to_string(),
                    i.name().to_string(),
                    serde_json::to_value(i.named()).unwrap_or_default(),
                )
            });
        }
    }

    fn recipe(&self, r: &recipe::Recipe, raw: &[u8], ts: f64) -> Record {
        Record {
            raw: Some(raw.to_vec()),
            layout: recipe::LAYOUT.into(),
            seen_at: ts as i64,
            ..self.record(
                "recipe",
                r.id.to_string(),
                r.name.clone(),
                serde_json::to_value(r).unwrap_or_default(),
            )
        }
    }

    /// Add each task whose messages arrived since the last tick to `out`.
    /// A task is only kept once its description has been seen: a step
    /// alone has no title.
    pub fn tick(&mut self, out: &mut Vec<Record>) {
        for (id, ts) in std::mem::take(&mut self.tasks_changed) {
            let Some((t, raw)) = self.tasks.get(&id).and_then(task::Building::task) else {
                continue;
            };
            out.push(Record {
                raw: Some(raw),
                layout: task::LAYOUT.into(),
                seen_at: ts as i64,
                ..self.record(
                    "task",
                    id.to_string(),
                    t.title.clone(),
                    serde_json::to_value(&t).unwrap_or_default(),
                )
            });
        }
    }
}
