//! Finding serialized items inside application packets, and reading them.
//!
//! Like ItemCollect, this does not depend on knowing which opcode carries
//! items: inventory, loot, merchants, links, previews and rewards all use
//! one serialization, and the patch-to-patch opcode shuffle would break any
//! list of them. Instead it looks for the shape every item's body has.
//!
//! An item's body starts (see [`crate::fields::table`]):
//!
//! ```text
//! [1 byte] [itemclass u8] [name\0] [lore\0] [idfile u32] [idfileextra u32]
//! [id u32] [weight i32] [norent u8] [nodrop u8] [attunable u8] [size u8] ...
//! ```
//!
//! ItemCollect anchored on `idfile`, which in 2019 was the model as text
//! (`IT63\0`). It is a number now (63), so there is no text landmark left.
//! Instead every byte that could be a class (0, 1 or 2: common, container,
//! book) followed by a name, a lore line and a plausible id, weight and set
//! of flags is taken as an item. Each of those checks alone is weak; a
//! random spot in a packet passing all of them is not something a capture
//! has been seen to produce. Bags and augments serialize their contents after
//! themselves, so the search carries on past each item's start.

use crate::fields::{Kind, Layout};
use serde::Serialize;
use std::collections::BTreeMap;

/// One field's value.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Value {
    Int(i64),
    Float(f64),
    Text(String),
}

impl Value {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Int(n) => write!(f, "{n}"),
            Value::Float(x) => write!(f, "{x}"),
            Value::Text(s) => write!(f, "{s:?}"),
        }
    }
}

/// One item, as read.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    /// Where in the packet body it starts and where the layout ran out.
    pub start: usize,
    pub end: usize,
    /// Whether every entry in the layout fit in the packet. An item cut off
    /// by the end of its packet still has its name and id, and is less
    /// trustworthy past wherever it stopped.
    pub complete: bool,
    /// Whose layout it was read by, EverQuest's or Legends'.
    pub layout: Layout,
    /// In wire order.
    pub fields: Vec<(&'static str, Value)>,
}

impl Item {
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        self.get(name).and_then(Value::as_int)
    }

    pub fn text(&self, name: &str) -> &str {
        match self.get(name) {
            Some(Value::Text(s)) => s,
            _ => "",
        }
    }

    pub fn id(&self) -> u32 {
        self.int("id").unwrap_or(0) as u32
    }

    pub fn name(&self) -> &str {
        self.text("name")
    }

    /// Every field by name, for JSON.
    pub fn named(&self) -> BTreeMap<&'static str, Value> {
        self.fields.iter().cloned().collect()
    }
}

/// Every item in one packet body, in whichever layout fits each: for
/// exploring a capture whose game is not known. An item with no stats and no
/// class or race fits both and is read as EverQuest's, so when the game is
/// known, [`find_as`] is right.
pub fn find(data: &[u8]) -> Vec<Item> {
    find_in(data, &[Layout::Eq, Layout::Legends])
}

/// Every item in one packet body, read by one game's layout.
pub fn find_as(data: &[u8], layout: Layout) -> Vec<Item> {
    find_in(data, &[layout])
}

fn find_in(data: &[u8], layouts: &[Layout]) -> Vec<Item> {
    let mut out = Vec::new();
    let mut k = 1;
    while k + 2 < data.len() {
        if let Some(item) = item_at(data, k, layouts) {
            // Not past the item's end: a bag's contents may be inside it.
            k = (item.start + 2).max(k + 1);
            out.push(item);
        } else {
            k += 1;
        }
    }
    out
}

/// Text the client prints: ASCII and Latin-1, no control characters.
fn printable(b: u8) -> bool {
    b >= 0x20 && b != 0x7f
}

/// A NUL-terminated printable string at `at`, as its length (no NUL).
fn cstr(data: &[u8], at: usize, max: usize) -> Option<usize> {
    let n = data.get(at..)?.iter().take(max + 1).position(|&b| b == 0)?;
    data[at..at + n].iter().all(|&b| printable(b)).then_some(n)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// The item whose class byte is at `k`, if the bytes there look like one.
fn item_at(data: &[u8], k: usize, layouts: &[Layout]) -> Option<Item> {
    if data[k] > 2 {
        return None;
    }
    let first = data[k + 1];
    if !(first.is_ascii_alphanumeric() || matches!(first, b'#' | b'*' | b'\'' | b'`')) {
        return None;
    }
    let name = cstr(data, k + 1, 128)?;
    // A name is words: at least two letters, and not a hex or base-62 tag
    // like the instance ids that precede every item.
    let text = &data[k + 1..k + 1 + name];
    let letters = text.iter().filter(|b| b.is_ascii_alphabetic()).count();
    if name < 2
        || letters < 2
        || (name >= 12 && !text.contains(&b' ') && text.iter().any(u8::is_ascii_digit))
    {
        return None;
    }
    let lore_at = k + 1 + name + 1;
    let lore = cstr(data, lore_at, 2048)?;
    let at = lore_at + lore + 1;
    // Legends' layout moves everything after the stats 39 bytes later. An
    // item with no stats can fit both: zeros read as zeros. Then the one
    // whose classes and races are filled in is the item's (every item
    // captured names at least one of each); EverQuest's if neither.
    let fits: Vec<Layout> = layouts
        .iter()
        .copied()
        .filter(|&l| plausible(data, at, l) == Some(true))
        .collect();
    let named = |l: Layout| {
        let d = l.shift();
        u32_at(data, at + d + 75).unwrap_or(0) != 0 && u32_at(data, at + d + 79).unwrap_or(0) != 0
    };
    let layout = match fits[..] {
        [] => return None,
        [l] => l,
        _ => fits
            .iter()
            .copied()
            .find(|&l| named(l))
            .unwrap_or(Layout::Eq),
    };
    Some(read(data, k - 1, layout))
}

/// Whether the fixed fields after an item's lore (at `at`) look like an
/// item's in `layout`; `None` if the data ends first.
fn plausible(data: &[u8], at: usize, layout: Layout) -> Option<bool> {
    let idfile = u32_at(data, at)?;
    let id = u32_at(data, at + 8)?;
    let weight = u32_at(data, at + 12)?;
    let flags = data.get(at + 16..at + 20)?;
    let slots = u32_at(data, at + 20)?;
    let icon = u32_at(data, at + 28)?;
    let d = layout.shift();
    let classes = u32_at(data, at + d + 75)?;
    let races = u32_at(data, at + d + 79)?;
    let reqlevel = u32_at(data, at + d + 124)?;
    let reclevel = u32_at(data, at + d + 128)?;
    // Bounds well past anything in the catalogue (ids run from 1001 to ~1.2
    // million,
    // icons ~10,000, slots are 23 bits, classes 16, races 16 and a few
    // high bits), and tight enough that noise fails. The class and level
    // checks are what turned away the last false matches in a 3,600-item
    // capture: names read from other messages, followed by stray bytes.
    Some(
        idfile < 100_000
            && (1000..5_000_000).contains(&id)
            && weight < 100_000
            && flags[0] <= 1
            && flags[1] <= 1
            && flags[2] <= 1
            && flags[3] <= 8
            && slots < 1 << 24
            && (1..100_000).contains(&icon)
            && classes < 1 << 16
            && races < 1 << 20
            && reqlevel <= 255
            && reclevel <= 255
            && (layout == Layout::Eq || legends_stats_fit(data, at)),
    )
}

/// In Legends' layout the resists and stats are 4-byte integers holding
/// small numbers: each one's top two bytes are 0 (or 0xffff, negative).
/// EverQuest's one-byte stats read this way rarely pass.
fn legends_stats_fit(data: &[u8], at: usize) -> bool {
    (0..13).all(|i| match data.get(at + 34 + i * 4..at + 38 + i * 4) {
        Some(b) => matches!((b[2], b[3]), (0, 0) | (0xff, 0xff)),
        None => false,
    })
}

/// Read one item whose body starts at `start`, by `layout`'s table.
pub fn read(data: &[u8], start: usize, layout: Layout) -> Item {
    walk(data, start, layout, |_, _, _, _| {})
}

/// [`read`], calling `each(entry index, offset, bytes, value)` for every
/// table entry as it is read. For working out a changed layout.
pub fn walk(
    data: &[u8],
    start: usize,
    layout: Layout,
    mut each: impl FnMut(usize, usize, &[u8], &Value),
) -> Item {
    let mut fields = Vec::new();
    let mut i = start;
    let mut complete = true;
    for (entry, &(name, kind)) in layout.table().iter().enumerate() {
        let need = match kind {
            Kind::U8 | Kind::I8 => Some(1),
            Kind::U32 | Kind::I32 | Kind::F32 => Some(4),
            Kind::Raw(n) => Some(n),
            Kind::Str => data
                .get(i..)
                .and_then(|d| d.iter().position(|&b| b == 0))
                .map(|n| n + 1),
        };
        let Some(need) = need.filter(|n| i + n <= data.len()) else {
            complete = false;
            break;
        };
        let b = &data[i..i + need];
        let value = match kind {
            Kind::U8 => Value::Int(b[0] as i64),
            Kind::I8 => Value::Int(b[0] as i8 as i64),
            Kind::U32 => Value::Int(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64),
            Kind::I32 => Value::Int(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64),
            Kind::F32 => Value::Float(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64),
            Kind::Str => Value::Text(latin1(&b[..need - 1])),
            Kind::Raw(_) => Value::Text(hex(b)),
        };
        each(entry, i, b, &value);
        fields.push((name, value));
        i += need;
    }
    Item {
        start,
        end: i,
        complete,
        layout,
        fields,
    }
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Serialize an item by EverQuest's table, every field zero or empty
    /// except the ones given.
    pub fn encode(given: &[(&str, Value)]) -> Vec<u8> {
        encode_as(Layout::Eq, given)
    }

    pub fn encode_as(layout: Layout, given: &[(&str, Value)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, kind) in layout.table() {
            let v = given.iter().find(|(n, _)| *n == name).map(|(_, v)| v);
            match (kind, v) {
                (Kind::Str, Some(Value::Text(s))) => out.extend(s.bytes()),
                (Kind::Str, _) => {}
                (Kind::F32, Some(Value::Float(x))) => out.extend((*x as f32).to_le_bytes()),
                (Kind::U8 | Kind::I8, Some(Value::Int(n))) => out.push(*n as u8),
                (Kind::U32 | Kind::I32, Some(Value::Int(n))) => {
                    out.extend((*n as u32).to_le_bytes())
                }
                (Kind::U8 | Kind::I8, _) => out.push(0),
                (Kind::Raw(n), _) => out.extend(std::iter::repeat_n(0, n)),
                _ => out.extend([0; 4]),
            }
            if kind == Kind::Str {
                out.push(0);
            }
        }
        out
    }

    fn sample() -> Vec<(&'static str, Value)> {
        vec![
            ("itemclass", Value::Int(0)),
            ("name", Value::Text("Cloth Cap".into())),
            ("lore", Value::Text("Cloth Cap".into())),
            ("idfile", Value::Int(63)),
            ("id", Value::Int(1001)),
            ("weight", Value::Int(2)),
            ("icon", Value::Int(639)),
            ("ac", Value::Int(2)),
            ("astr", Value::Int(-3)),
            ("reqlevel", Value::Int(0)),
            ("charmfile", Value::Text("AllAllIntDesc".into())),
            ("attack", Value::Int(16)),
            ("focuseffect", Value::Int(2335)),
            ("focusname", Value::Text("Firiona's Revival II".into())),
            ("heroic_str", Value::Int(4)),
            ("clairvoyance", Value::Int(30)),
        ]
    }

    #[test]
    fn a_legends_item_reads_back_as_written() {
        let mut packet = vec![0xaa; 40];
        let mut given = sample();
        given.extend([
            ("classes", Value::Int(8192)),
            ("races", Value::Int(0x3ffff)),
            ("damage", Value::Int(45)),
        ]);
        packet.extend(encode_as(Layout::Legends, &given));
        let items = find_as(&packet, Layout::Legends);
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert_eq!((it.layout, it.end), (Layout::Legends, packet.len()));
        assert_eq!(
            (
                it.int("ac"),
                it.int("astr"),
                it.int("classes"),
                it.int("damage"),
                it.int("heroic_str")
            ),
            (Some(2), Some(-3), Some(8192), Some(45), Some(4))
        );
        // Guessing finds the same, and EverQuest's layout alone does not.
        assert_eq!(find(&packet)[0].layout, Layout::Legends);
        assert!(find_as(&packet, Layout::Eq)
            .iter()
            .all(|i| i.int("classes") != Some(8192)));
    }

    #[test]
    fn an_item_reads_back_as_written() {
        let mut packet = vec![0xaa; 40];
        packet.extend(encode(&sample()));
        let items = find(&packet);
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert!(it.complete);
        assert_eq!(it.start, 40);
        assert_eq!(it.end, packet.len());
        assert_eq!(it.name(), "Cloth Cap");
        assert_eq!(it.id(), 1001);
        assert_eq!(it.int("ac"), Some(2));
        assert_eq!(it.int("astr"), Some(-3));
        assert_eq!(it.int("idfile"), Some(63));
        // Past the variable text fields, which move everything after them.
        assert_eq!(it.text("charmfile"), "AllAllIntDesc");
        assert_eq!(it.int("attack"), Some(16));
        assert_eq!(it.int("focuseffect"), Some(2335));
        assert_eq!(it.text("focusname"), "Firiona's Revival II");
        assert_eq!(it.int("heroic_str"), Some(4));
        assert_eq!(it.int("clairvoyance"), Some(30));
    }

    #[test]
    fn a_bag_and_its_contents_are_both_found() {
        let mut packet = encode(&sample());
        let mut inner = sample();
        inner[1].1 = Value::Text("Rusty Dagger".into());
        inner[4].1 = Value::Int(7007);
        packet.extend([0x10, 0x20]);
        packet.extend(encode(&inner));
        let ids: Vec<u32> = find(&packet).iter().map(Item::id).collect();
        assert_eq!(ids, [1001, 7007]);
    }

    #[test]
    fn a_cut_off_item_keeps_its_name_and_id() {
        let mut packet = encode(&sample());
        // Past the fields the search checks (to reclevel), short of the rest.
        packet.truncate(200);
        let items = find(&packet);
        assert_eq!(items.len(), 1);
        assert!(!items[0].complete);
        assert_eq!(items[0].id(), 1001);
    }

    #[test]
    fn text_alone_is_not_an_item() {
        // A class byte, a name and a lore line, then nothing like an id.
        assert!(find(b"\x05\x00\x01Some Name\x00some lore\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff").is_empty());
    }
}
