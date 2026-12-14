//! Tasks (quests in the task journal), as the server sends them: one
//! [`Description`] per task and one [`Step`] message per step. The server
//! sends them all at login and again on every zone, so the same task
//! arrives many times a session.
//!
//! Strings come two ways here: *length-prefixed* (a u32 LE length, then the
//! text with no NUL) and *NUL-terminated*. All numbers are u32 LE unless
//! marked.
//!
//! The description:
//!
//! | size | field                                                       |
//! |-----:|-------------------------------------------------------------|
//! |    4 | journal slot (the character's, not kept)                    |
//! |    4 | task id                                                     |
//! |   1  | u8: open the journal (0 or 1)                               |
//! |    4 | task type: 1 shared (missions), 2 solo (confirmed in game)  |
//! |    4 | reward type                                                 |
//! |  len | title, length-prefixed                                      |
//! |    4 | time limit, seconds; 0 for none                             |
//! |    4 | when the character took it (theirs, not kept)               |
//! |  len | description, length-prefixed; see below                     |
//! |  43+ | the rest, below                                             |
//!
//! The rest, from its start: u8 1; the coin reward in copper (u32); 9
//! bytes not yet read; the reward items as one length-prefixed string at
//! offset 14 (empty for a coin-only task); then 25 bytes ending in the
//! lowest level and the highest level (u32 each) and 4 zero bytes. So the
//! rest is 43 bytes plus the length of the reward text.
//!
//! The reward text is the game's item links: each a 0x12 byte, 91 hex
//! digits of which the 2nd to 6th are the item id, the item's name, and
//! 0x12 again ("Freshman Baker Scorecard", 95086). The id read this way
//! matched the decoded item for all 12 links in one session whose item
//! was also seen whole.
//!
//! The description text is the window's: an introduction (with `<br>`s),
//! then each step's text as `[n,text]`, or `[n,m,text]` for text shared by
//! steps n and m, numbered from 1.
//!
//! A step:
//!
//! | size | field                                                       |
//! |-----:|-------------------------------------------------------------|
//! |    4 | journal slot                                                |
//! |    4 | task type                                                   |
//! |    4 | task id                                                     |
//! |    4 | step, numbered from 0                                       |
//! |    4 | 0                                                           |
//! |    4 | what to do ([`step_kind`]); 0xffffffff for a step not yet   |
//! |      | reached, which ends there with one more byte                |
//! |   1  | u8 0                                                        |
//! |  NUL | target ("glowing scarabs")                                  |
//! |  len | item ("Riven Arcana Imbued Timber")                         |
//! |    4 | how many                                                    |
//! |  len | skills, "-1" for any                                        |
//! |  len | spells, "0" for none                                        |
//! |    4 | 0                                                           |
//! |  NUL | zone ids, "418"                                             |
//! |    4 | 0                                                           |
//! |  NUL | the step's own text, when it has one ("Kill Jellyfish")     |
//! |    4 | how many done so far (the character's, not kept)            |
//! |   1  | u8 1                                                        |
//! |  NUL | zone ids again                                              |
//!
//! Read from EverQuest on 2026-12-01: 6 tasks, 16 different step messages,
//! every one read to its last byte. Like items, tasks are found by shape,
//! not opcode. Nothing kept is particular to the character: the slot, the
//! time taken and the progress are left out, so a task resent later is the
//! same record.

use serde::Serialize;
use std::collections::BTreeMap;

/// Stored with each task record. The raw copy kept beside it is each
/// message as a u32 LE length and the bytes: the description, then the
/// steps in order.
/// Changed when `reward_items` was added.
pub const LAYOUT: &str = "task-2026-12-01c";

/// A step not yet reached: its kind is this, and nothing else is sent.
const HIDDEN: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Task {
    pub id: u32,
    pub title: String,
    /// 1 for a shared task (missions), 2 for a solo task.
    #[serde(rename = "type")]
    pub kind: u32,
    /// The alternate currency the task pays in, by id (65 is Coveted
    /// Scrip); 0 when it pays none. See `currency`.
    pub reward_type: u32,
    /// Seconds; 0 when there is no time limit.
    pub time_limit: u32,
    /// The introduction, without the step texts.
    pub description: String,
    /// Copper; `None` where the end of the message was not as seen so far.
    pub coin: Option<u32>,
    pub min_level: Option<u32>,
    pub max_level: Option<u32>,
    /// Items the task gives, from their links.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reward_items: Vec<RewardItem>,
    /// Alternate currency it pays: `reward_type` and the amount.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<Currency>,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Currency {
    pub id: u32,
    /// Where known ("Coveted Scrip").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'static str>,
    pub amount: u32,
}

/// Alternate currencies by id, as far as seen with a name. 65 from the
/// Plane of Love and Plane of Greed missions (December 2026).
pub fn currency_name(id: u32) -> Option<&'static str> {
    match id {
        65 => Some("Coveted Scrip"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// From 0.
    pub index: u32,
    /// `None` until the character reaches the step: the server sends only
    /// that it exists.
    #[serde(rename = "type")]
    pub kind: Option<u32>,
    #[serde(rename = "type_name", skip_serializing_if = "Option::is_none")]
    pub kind_name: Option<&'static str>,
    /// What the window says to do: the step's own text, else its part of
    /// the description.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub item: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub count: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<u32>,
    /// As sent, where not the "any" ("-1") and "none" ("0") seen so far.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub skills: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub spells: String,
}

/// An item a task gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RewardItem {
    pub id: u32,
    pub name: String,
}

/// The items in text holding the game's item links.
pub fn links(text: &str) -> Vec<RewardItem> {
    text.split('\u{12}')
        .skip(1)
        .step_by(2)
        .filter_map(|link| {
            let hex = link.get(..91)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let id = u32::from_str_radix(&hex[1..6], 16).ok()?;
            let name = &link[91..];
            (id > 0 && !name.is_empty()).then(|| RewardItem {
                id,
                name: name.to_string(),
            })
        })
        .collect()
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A task's description message, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    pub id: u32,
    pub title: String,
    pub kind: u32,
    pub reward_type: u32,
    pub time_limit: u32,
    /// The introduction, and each step's text by step (from 0).
    pub intro: String,
    pub step_text: BTreeMap<u32, String>,
    pub coin: Option<u32>,
    pub min_level: Option<u32>,
    pub max_level: Option<u32>,
    pub reward_items: Vec<RewardItem>,
    pub currency: Option<Currency>,
}

/// A step message, read: the task it is of, and the step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepOf {
    pub task: u32,
    pub step: Step,
    /// How many the character has done so far: the character's, so never
    /// part of the task record. A counted kill resends the step with this
    /// one higher.
    pub done: u32,
}

/// Step kinds by the names EQEmu gives them. Kill (2) and collect (13)
/// are confirmed by captures; the rest are EQEmu's.
pub fn step_kind(kind: u32) -> Option<&'static str> {
    Some(match kind {
        1 => "deliver",
        2 => "kill",
        3 => "loot",
        4 => "speak with",
        5 => "explore",
        6 => "tradeskill",
        7 => "fish",
        8 => "forage",
        9 => "cast on",
        10 => "use skill on",
        11 => "touch",
        13 => "collect",
        100 => "give coin",
        _ => return None,
    })
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }

    fn u32(&mut self) -> Option<u32> {
        let v = u32::from_le_bytes(self.b.get(self.at..self.at + 4)?.try_into().ok()?);
        self.at += 4;
        Some(v)
    }

    fn text(bytes: &[u8], max: usize) -> Option<String> {
        (bytes.len() <= max
            && bytes
                .iter()
                .all(|&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r'))
        .then(|| String::from_utf8_lossy(bytes).into_owned())
    }

    /// Length-prefixed.
    fn counted(&mut self, max: usize) -> Option<String> {
        let n = self.u32()? as usize;
        if n > max {
            return None;
        }
        let s = Self::text(self.b.get(self.at..self.at + n)?, max)?;
        self.at += n;
        Some(s)
    }

    fn nul(&mut self, max: usize) -> Option<String> {
        let rest = self.b.get(self.at..)?;
        let n = rest.iter().position(|&b| b == 0)?;
        let s = Self::text(&rest[..n], max)?;
        self.at += n + 1;
        Some(s)
    }

    fn left(&self) -> usize {
        self.b.len() - self.at
    }
}

/// The task description in an app message, if the message is one.
pub fn parse_description(body: &[u8]) -> Option<Description> {
    let mut r = Reader { b: body, at: 0 };
    let slot = r.u32()?;
    let id = r.u32()?;
    let open = r.u8()?;
    let kind = r.u32()?;
    let reward_type = r.u32()?;
    if slot > 255 || !(1..10_000_000).contains(&id) || open > 1 || kind > 16 || reward_type > 255 {
        return None;
    }
    let title = r.counted(256)?;
    if title.len() < 3 || title.chars().filter(char::is_ascii_alphabetic).count() < 3 {
        return None;
    }
    let time_limit = r.u32()?;
    let _taken = r.u32()?;
    let text = r.counted(16_384)?;
    let rest = &body[r.at..];
    if rest.len() < 13 || rest[0] > 1 {
        return None;
    }
    let le = |o: usize| u32::from_le_bytes(rest[o..o + 4].try_into().unwrap());
    // The reward text's length, where the rest is long enough to have one
    // and its length accounts for the whole rest.
    let reward_len = (rest.len() >= 43)
        .then(|| le(14) as usize)
        .filter(|&n| rest.len() == 43 + n);
    let (coin, min_level, max_level, reward_items, currency) = match reward_len {
        Some(n) => {
            let (lo, hi) = (le(rest.len() - 12), le(rest.len() - 8));
            let levels = lo <= hi && hi <= 255;
            let text = String::from_utf8_lossy(&rest[18..18 + n]);
            // Right after the reward text: how much of the currency
            // `reward_type` names.
            let amount = le(18 + n);
            let currency = (reward_type != 0 && amount != 0).then(|| Currency {
                id: reward_type,
                name: currency_name(reward_type),
                amount,
            });
            (
                Some(le(1)),
                levels.then_some(lo),
                levels.then_some(hi),
                links(&text),
                currency,
            )
        }
        None => (None, None, None, Vec::new(), None),
    };
    let (intro, step_text) = split_steps(&text);
    Some(Description {
        id,
        title,
        kind,
        reward_type,
        time_limit,
        intro,
        step_text,
        coin,
        min_level,
        max_level,
        reward_items,
        currency,
    })
}

/// The introduction, and the `[n,...,text]` step texts by step from 0.
fn split_steps(text: &str) -> (String, BTreeMap<u32, String>) {
    let mut steps = BTreeMap::new();
    let mut intro = String::new();
    let mut rest = text;
    while let Some(open) = rest.find('[') {
        let Some(close) = rest[open..].find(']').map(|c| open + c) else {
            break;
        };
        let inner = &rest[open + 1..close];
        let mut fields = inner.split(',');
        let mut numbers = Vec::new();
        let mut text_at = 0;
        for f in fields.by_ref() {
            match f.trim().parse::<u32>() {
                Ok(n) if (1..=256).contains(&n) => {
                    numbers.push(n - 1);
                    text_at += f.len() + 1;
                }
                _ => break,
            }
        }
        if numbers.is_empty() || text_at > inner.len() {
            // Not step markup; part of the text.
            intro.push_str(&rest[..=close]);
            rest = &rest[close + 1..];
            continue;
        }
        intro.push_str(&rest[..open]);
        let t = inner[text_at..].trim().to_string();
        for n in numbers {
            steps.insert(n, t.clone());
        }
        rest = &rest[close + 1..];
    }
    intro.push_str(rest);
    let intro = intro.trim().trim_end_matches("<br>").trim().to_string();
    (intro, steps)
}

/// The task step in an app message, if the message is one.
pub fn parse_step(body: &[u8]) -> Option<StepOf> {
    let mut r = Reader { b: body, at: 0 };
    let slot = r.u32()?;
    let task_kind = r.u32()?;
    let task = r.u32()?;
    let index = r.u32()?;
    let zero = r.u32()?;
    let kind = r.u32()?;
    if slot > 255 || task_kind > 16 || !(1..10_000_000).contains(&task) || index > 255 || zero != 0
    {
        return None;
    }
    let empty = |index| Step {
        index,
        kind: None,
        kind_name: None,
        text: String::new(),
        target: String::new(),
        item: String::new(),
        count: 0,
        zones: Vec::new(),
        skills: String::new(),
        spells: String::new(),
    };
    if kind == HIDDEN {
        return (r.left() == 1).then(|| StepOf {
            task,
            step: empty(index),
            done: 0,
        });
    }
    if kind > 1000 || r.u8()? != 0 {
        return None;
    }
    let target = r.nul(256)?;
    let item = r.counted(256)?;
    let count = r.u32()?;
    let skills = r.counted(256)?;
    let spells = r.counted(256)?;
    let _ = r.u32()?;
    let zones = r.nul(256)?;
    let _ = r.u32()?;
    let text = r.nul(1024)?;
    let done = r.u32()?;
    let _ = r.u8()?;
    let _zones_again = r.nul(256)?;
    if r.left() != 0 || count > 1_000_000 || !zones.bytes().all(|b| b.is_ascii_digit() || b == b',')
    {
        return None;
    }
    Some(StepOf {
        task,
        done,
        step: Step {
            kind: Some(kind),
            kind_name: step_kind(kind),
            text,
            target,
            item,
            count,
            zones: zones
                .split(',')
                .filter_map(|z| z.parse().ok())
                .filter(|&z| z != 0)
                .collect(),
            skills: if skills == "-1" {
                String::new()
            } else {
                skills
            },
            spells: if spells == "0" { String::new() } else { spells },
            ..empty(index)
        },
    })
}

/// A task, as much as is known of it: what its description says, and the
/// steps sent. A step reached replaces one not yet reached, never the other
/// way round.
#[derive(Debug, Clone, Default)]
pub struct Building {
    pub description: Option<(Description, Vec<u8>)>,
    pub steps: BTreeMap<u32, (Step, Vec<u8>)>,
}

impl Building {
    pub fn step(&mut self, s: Step, raw: &[u8]) {
        match self.steps.get(&s.index) {
            Some((known, _)) if known.kind.is_some() && s.kind.is_none() => {}
            _ => {
                self.steps.insert(s.index, (s, raw.to_vec()));
            }
        }
    }

    /// The task, once its description has arrived, and its messages as the
    /// raw copy ([`LAYOUT`]).
    pub fn task(&self) -> Option<(Task, Vec<u8>)> {
        let (d, raw) = self.description.as_ref()?;
        let mut steps: BTreeMap<u32, Step> = self
            .steps
            .iter()
            .map(|(&i, (s, _))| (i, s.clone()))
            .collect();
        // Steps the description mentions but no message has (yet).
        for &i in d.step_text.keys() {
            steps.entry(i).or_insert_with(|| Step {
                index: i,
                kind: None,
                kind_name: None,
                text: String::new(),
                target: String::new(),
                item: String::new(),
                count: 0,
                zones: Vec::new(),
                skills: String::new(),
                spells: String::new(),
            });
        }
        for s in steps.values_mut() {
            if s.text.is_empty() {
                if let Some(t) = d.step_text.get(&s.index) {
                    s.text = t.clone();
                }
            }
        }
        let mut out = Vec::new();
        for m in std::iter::once(raw).chain(self.steps.values().map(|(_, r)| r)) {
            out.extend((m.len() as u32).to_le_bytes());
            out.extend(m);
        }
        Some((
            Task {
                id: d.id,
                title: d.title.clone(),
                kind: d.kind,
                reward_type: d.reward_type,
                time_limit: d.time_limit,
                description: d.intro.clone(),
                coin: d.coin,
                min_level: d.min_level,
                max_level: d.max_level,
                reward_items: d.reward_items.clone(),
                currency: d.currency.clone(),
                steps: steps.into_values().collect(),
            },
            out,
        ))
    }
}

/// What [`feed`] read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fed {
    pub task: u32,
    /// The description, rather than a step: a sighting of the task.
    pub description: bool,
}

/// What a task message adds to the tasks being built, if it is one.
pub fn feed(tasks: &mut BTreeMap<u32, Building>, body: &[u8]) -> Option<Fed> {
    if let Some(d) = parse_description(body) {
        let task = d.id;
        tasks.entry(task).or_default().description = Some((d, body.to_vec()));
        return Some(Fed {
            task,
            description: true,
        });
    }
    let s = parse_step(body)?;
    tasks.entry(s.task).or_default().step(s.step, body);
    Some(Fed {
        task: s.task,
        description: false,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn counted(b: &mut Vec<u8>, s: &str) {
        b.extend((s.len() as u32).to_le_bytes());
        b.extend(s.as_bytes());
    }

    pub(crate) fn description(
        id: u32,
        title: &str,
        text: &str,
        coin: u32,
        levels: (u32, u32),
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(0u32.to_le_bytes());
        b.extend(id.to_le_bytes());
        b.push(0);
        b.extend(2u32.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        counted(&mut b, title);
        b.extend(0u32.to_le_bytes());
        b.extend(975_514u32.to_le_bytes());
        counted(&mut b, text);
        b.push(1);
        b.extend(coin.to_le_bytes());
        b.extend([1, 0, 0, 0]);
        b.extend([0; 13]);
        b.push(1);
        b.extend([1, 0, 0, 0, 1, 0, 0, 0]);
        b.extend(levels.0.to_le_bytes());
        b.extend(levels.1.to_le_bytes());
        b.extend([0; 4]);
        b
    }

    /// A step message, laid out as the server sends one (synthetic).
    #[allow(clippy::too_many_arguments)]
    fn step_msg(
        task_kind: u32,
        task: u32,
        index: u32,
        kind: u32,
        target: &str,
        item: &str,
        count: u32,
        zones: &str,
        text: &str,
        done: u32,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [0, task_kind, task, index, 0, kind] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b.extend(target.as_bytes());
        b.push(0);
        counted(&mut b, item);
        b.extend(count.to_le_bytes());
        counted(&mut b, "-1");
        counted(&mut b, "0");
        b.extend(0u32.to_le_bytes());
        b.extend(zones.as_bytes());
        b.push(0);
        b.extend(0u32.to_le_bytes());
        b.extend(text.as_bytes());
        b.push(0);
        b.extend(done.to_le_bytes());
        b.push(1);
        b.extend(zones.as_bytes());
        b.push(0);
        b
    }

    /// "glowing scarabs" (task 18068, step 0): kill 5, in zone 418.
    fn scarabs() -> Vec<u8> {
        step_msg(2, 18068, 0, 2, "glowing scarabs", "", 5, "418", "", 0)
    }
    /// Task 11585 step 1: collect 2 timber, no zone.
    fn timber() -> Vec<u8> {
        step_msg(
            2,
            11585,
            1,
            13,
            "",
            "Riven Arcana Imbued Timber",
            2,
            "0",
            "",
            0,
        )
    }
    /// Task 11585 step 2, not yet reached.
    fn hidden_step() -> Vec<u8> {
        let mut b = Vec::new();
        for v in [2, 2, 11585, 2, 0, HIDDEN] {
            b.extend(v.to_le_bytes());
        }
        b.push(0);
        b
    }
    /// Task 11629 step 0: its own text, and 4 of 5 done.
    fn jellyfish() -> Vec<u8> {
        step_msg(2, 11629, 0, 2, "", "", 5, "883", "Kill Jellyfish", 4)
    }

    /// A mission (a shared task, type 1): reward type 0x41, a six-hour
    /// limit, and no step markup in its description; its steps say
    /// themselves what to do. Synthetic, in EverQuest's December 2026
    /// layout.
    fn mission() -> [Vec<u8>; 3] {
        let mut d = Vec::new();
        d.extend(0u32.to_le_bytes());
        d.extend(10841u32.to_le_bytes());
        d.push(0);
        d.extend(1u32.to_le_bytes());
        d.extend(0x41u32.to_le_bytes());
        counted(&mut d, "Queen of Thorns");
        d.extend(21_600u32.to_le_bytes());
        d.extend(0u32.to_le_bytes());
        counted(
            &mut d,
            "After a devastating betrayal, a queen seeks revenge.",
        );
        let reward = "";
        d.push(0);
        d.extend(0u32.to_le_bytes());
        d.extend([0; 9]);
        d.extend((reward.len() as u32).to_le_bytes());
        d.extend(reward.as_bytes());
        d.extend(45u32.to_le_bytes());
        d.extend([0; 9]);
        d.extend(110u32.to_le_bytes());
        d.extend(200u32.to_le_bytes());
        d.extend([0; 4]);
        [
            d,
            step_msg(
                1,
                10841,
                0,
                16,
                "Scorn",
                "",
                1,
                "888",
                "Defeat Scorn, The Queen of Thorns",
                0,
            ),
            step_msg(
                1,
                10841,
                1,
                2,
                "a_tanglethorn_chest",
                "",
                1,
                "888",
                "Loot the tanglethorn chest",
                0,
            ),
        ]
    }

    #[test]
    fn reads_a_description() {
        let b = description(
            18068,
            "A Simple Task - Level 75",
            "Complete the task that Franklin gave you.",
            125_000,
            (71, 200),
        );
        let d = parse_description(&b).unwrap();
        assert_eq!(
            (
                d.id,
                d.title.as_str(),
                d.intro.as_str(),
                d.coin,
                d.min_level,
                d.max_level
            ),
            (
                18068,
                "A Simple Task - Level 75",
                "Complete the task that Franklin gave you.",
                Some(125_000),
                Some(71),
                Some(200)
            )
        );
        assert!(d.step_text.is_empty());
        assert!(parse_description(&b[..b.len() - 40]).is_none());
        assert!(parse_description(&[0; 64]).is_none());
    }

    #[test]
    fn reward_items_come_from_their_links() {
        // Shaped like the link the server sends in a task's reward.
        let mut link = String::from("\u{12}01736E");
        link.push_str(&"0".repeat(77));
        link.push_str("6AFFE8F5Freshman Baker Scorecard\u{12}");
        assert_eq!(link.len(), 117);
        let mut b = description(10454, "Freshman Baker Test", "Bake.", 0, (1, 200));
        // Put the link in the empty reward text: its length at 14 of the rest.
        let rest = b.len() - 43;
        b[rest + 14..rest + 18].copy_from_slice(&117u32.to_le_bytes());
        let at = rest + 18;
        b.splice(at..at, link.bytes());
        let d = parse_description(&b).unwrap();
        assert_eq!(
            d.reward_items,
            [RewardItem {
                id: 95086,
                name: "Freshman Baker Scorecard".into()
            }]
        );
        assert_eq!(
            (d.coin, d.min_level, d.max_level),
            (Some(0), Some(1), Some(200))
        );
        assert!(links("no links here").is_empty());
    }

    #[test]
    fn step_texts_come_out_of_the_description() {
        let (intro, steps) = split_steps(
            "Sarcrynn needs help.<br><br>[1,2,Kill tanglefoot and keep their lumber. ][3,Find the hymn. ][16,Return to Sarcrynn. ]",
        );
        assert_eq!(intro, "Sarcrynn needs help.");
        assert_eq!(steps[&0], "Kill tanglefoot and keep their lumber.");
        assert_eq!(steps[&1], steps[&0]);
        assert_eq!(steps[&2], "Find the hymn.");
        assert_eq!(steps[&15], "Return to Sarcrynn.");
        // Brackets that are not step markup stay in the text.
        assert_eq!(split_steps("A [note] here").0, "A [note] here");
    }

    #[test]
    fn reads_steps_as_the_server_sends_them() {
        let s = parse_step(&scarabs()).unwrap();
        assert_eq!(s.task, 18068);
        assert_eq!(
            (
                s.step.index,
                s.step.kind_name,
                s.step.target.as_str(),
                s.step.count,
                s.step.zones.as_slice()
            ),
            (0, Some("kill"), "glowing scarabs", 5, &[418][..])
        );
        assert!(s.step.skills.is_empty() && s.step.spells.is_empty());
        let t = parse_step(&timber()).unwrap().step;
        assert_eq!(
            (t.kind_name, t.item.as_str(), t.count, t.zones.len()),
            (Some("collect"), "Riven Arcana Imbued Timber", 2, 0)
        );
        let j = parse_step(&jellyfish()).unwrap().step;
        assert_eq!(
            (j.text.as_str(), j.zones.as_slice()),
            ("Kill Jellyfish", &[883][..])
        );
        let h = parse_step(&hidden_step()).unwrap();
        assert_eq!((h.task, h.step.index, h.step.kind), (11585, 2, None));
        // A byte more or less is something else.
        let mut long = scarabs();
        long.push(0);
        assert!(parse_step(&long).is_none());
        assert!(parse_step(&scarabs()[..70]).is_none());
    }

    #[test]
    fn progress_is_not_part_of_the_task() {
        let mut more = jellyfish();
        let at = more.len() - 9;
        assert_eq!(more[at], 4, "the done count");
        more[at] = 5;
        let (a, b) = (
            parse_step(&more).unwrap(),
            parse_step(&jellyfish()).unwrap(),
        );
        assert_eq!(a.step, b.step, "the step itself is the same");
        assert_eq!((a.done, b.done), (5, 4), "the count is read apart");
    }

    #[test]
    fn a_task_is_built_from_its_messages() {
        let mut tasks = BTreeMap::new();
        let text = "Help.<br><br>[1,Kill tanglefoot. ][2,3,Gather timber. ]";
        assert_eq!(
            feed(
                &mut tasks,
                &description(11585, "Songs of Stability", text, 90_000, (126, 200))
            ),
            Some(Fed {
                task: 11585,
                description: true
            })
        );
        assert_eq!(
            feed(&mut tasks, &timber()),
            Some(Fed {
                task: 11585,
                description: false
            })
        );
        feed(&mut tasks, &hidden_step());
        // Sent again, not yet reached: the step read before stays.
        let mut hidden_1 = hidden_step();
        hidden_1[12] = 1;
        feed(&mut tasks, &hidden_1);
        let (t, raw) = tasks[&11585].task().unwrap();
        assert_eq!(t.description, "Help.");
        let got: Vec<_> = t
            .steps
            .iter()
            .map(|s| (s.index, s.kind, s.text.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (0, None, "Kill tanglefoot."),
                (1, Some(13), "Gather timber."),
                (2, None, "Gather timber.")
            ]
        );
        let first = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        assert_eq!(parse_description(&raw[4..4 + first]).unwrap().id, 11585);
        assert!(feed(&mut tasks, &[0; 30]).is_none());
    }

    #[test]
    fn a_mission_is_a_task_too() {
        let mut tasks = BTreeMap::new();
        for m in mission() {
            assert!(feed(&mut tasks, &m).is_some());
        }
        let (t, _) = tasks[&10841].task().unwrap();
        assert_eq!(
            (t.title.as_str(), t.kind, t.reward_type, t.time_limit),
            ("Queen of Thorns", 1, 0x41, 21_600)
        );
        assert_eq!((t.min_level, t.max_level), (Some(110), Some(200)));
        assert_eq!(
            t.currency,
            Some(Currency {
                id: 65,
                name: Some("Coveted Scrip"),
                amount: 45
            })
        );
        assert!(t.description.starts_with("After a devastating betrayal"));
        let steps: Vec<_> = t
            .steps
            .iter()
            .map(|s| (s.index, s.text.as_str(), s.target.as_str()))
            .collect();
        assert_eq!(
            steps,
            [
                (0, "Defeat Scorn, The Queen of Thorns", "Scorn"),
                (1, "Loot the tanglethorn chest", "a_tanglethorn_chest")
            ]
        );
    }
}
