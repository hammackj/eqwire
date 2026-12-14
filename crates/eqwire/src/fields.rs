//! The item layout: what a serialized item's bytes mean, in wire order.
//!
//! # Where it came from
//!
//! ItemCollect's last table (December 2019) was the starting point, and was
//! wrong in two ways by November 2026: the model (`idfile`) had become a
//! number instead of `IT63` text, and everything after `delay` had moved.
//! Its field numbers also stopped matching its own name list after field
//! 77, so its names past there were wrong even where its offsets were right.
//!
//! This table was re-derived from a capture of live EverQuest's bank,
//! inventory and merchant packets (3,525 items) by finding, for each
//! catalogue fact an item database holds (damage, delay, item type, attack, haste, stack
//! size, augment slots, all six spell effects, heroic stats, heal amount,
//! spell damage, clairvoyance), the one offset where every item carrying it
//! agreed. The shape matches EQEmu's RoF2 serialization closely, so RoF2's
//! names are used for the fields between the confirmed ones.
//!
//! **Confirmed** against the catalogue, item by item: everything from
//! `itemclass` to `itemtype`, the augment slot types, `attack`, `haste`,
//! `stacksize`, every `*effect`, the heroic stats, `healamt`, `spelldmg` and
//! `clairvoyance`. **RoF2's name, position only**: the rest, and the
//! `unknown_*` fields are bytes known to be there and not what they mean.
//!
//! Four text fields vary in length and move everything after them:
//! `name`, `lore`, `charmfile` (e.g. `AllAllIntDesc`) and each effect's name,
//! which the server fills only for focus effects.

/// How to read one field. All integers little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    U8,
    I8,
    U32,
    I32,
    F32,
    /// NUL-terminated.
    Str,
    /// Bytes whose meaning is not known, kept as hex.
    Raw(usize),
}

use Kind::*;

macro_rules! effect {
    ($p:literal) => {
        [
            (concat!($p, "effect"), I32),
            (concat!($p, "level2"), U8),
            (concat!($p, "type"), U32),
            (concat!($p, "level"), U8),
            (concat!($p, "charges"), I32),
            (concat!($p, "casttime"), I32),
            (concat!($p, "recast"), U32),
            (concat!($p, "recasttype"), I32),
            (concat!($p, "unk5"), U32),
            (concat!($p, "name"), Str),
            (concat!($p, "unk7"), I32),
        ]
    };
}

macro_rules! augslot {
    ($n:literal) => {
        [
            (concat!("augslot", $n, "type"), U32),
            (concat!("augslot", $n, "visible"), U8),
            (concat!("augslot", $n, "unk"), U8),
        ]
    };
}

const HEAD: &[(&str, Kind)] = &[
    // The last byte of the per-copy header that precedes every item.
    ("header_end", U8),
    ("itemclass", U8),
    ("name", Str),
    ("lore", Str),
    ("idfile", U32),
    ("idfileextra", U32),
    ("id", U32),
    // Tenths of a stone.
    ("weight", I32),
    ("norent", U8),
    // 0 is NO DROP.
    ("nodrop", U8),
    ("attunable", U8),
    ("size", U8),
    ("slots", U32),
    ("price", U32),
    ("icon", U32),
    ("benefitflag", U8),
    ("tradeskills", U8),
    // Cold and disease unsigned, the rest signed: ItemCollect read them so,
    // and the catalogue agrees (a cold resist of 226 is on file).
    ("cr", U8),
    ("dr", U8),
    ("pr", I8),
    ("mr", I8),
    ("fr", I8),
    ("svcorruption", I8),
    ("astr", I8),
    ("asta", I8),
    ("aagi", I8),
    ("adex", I8),
    ("acha", I8),
    ("aint", I8),
    ("awis", I8),
    ("hp", I32),
    ("mana", I32),
    ("endurance", I32),
    ("ac", I32),
    ("regen", I32),
    ("manaregen", I32),
    ("enduranceregen", I32),
    ("classes", U32),
    ("races", U32),
    ("deity", U32),
    ("skillmodvalue", I32),
    ("skillmodmax", I32),
    ("skillmodtype", I32),
    ("skillmodextra", I32),
    ("banedmgrace", U32),
    ("banedmgbody", U32),
    ("banedmgraceamt", I32),
    ("banedmgamt", I32),
    ("magic", U8),
    ("foodduration", I32),
    ("reqlevel", U32),
    ("reclevel", U32),
    ("reqskill", U32),
    // The instrument skill a bard item modifies (RoF2: BardType).
    ("instrumenttype", U32),
    ("light", U8),
    ("delay", U8),
    ("elemdmgtype", U8),
    ("elemdmgamt", U8),
    ("range", U8),
    ("damage", U32),
    ("color", U32),
    // 1 on every prestige item. 24 to 33 on some others, meaning unknown
    // (expansion numbers would fit); 0 on most.
    ("prestige", U32),
    ("itemtype", U8),
    ("material", U32),
    ("materialunk1", U32),
    ("elitematerial", U32),
    ("heroforge1", U32),
    ("heroforge2", U32),
    ("sellrate", F32),
    ("unknown_a182", U32),
    ("unknown_a186", U32),
    ("unknown_a190", U32),
    ("charmfile", Str),
    ("augtype", U32),
];

const MIDDLE: &[(&str, Kind)] = &[
    ("augrestrict", I32),
    ("augdistiller", U32),
    augslot!("1")[0],
    augslot!("1")[1],
    augslot!("1")[2],
    augslot!("2")[0],
    augslot!("2")[1],
    augslot!("2")[2],
    augslot!("3")[0],
    augslot!("3")[1],
    augslot!("3")[2],
    augslot!("4")[0],
    augslot!("4")[1],
    augslot!("4")[2],
    augslot!("5")[0],
    augslot!("5")[1],
    augslot!("5")[2],
    augslot!("6")[0],
    augslot!("6")[1],
    augslot!("6")[2],
    ("ldonpointtype", U32),
    ("ldontheme", U32),
    ("ldonprice", U32),
    ("ldonsellbackrate", U32),
    ("ldonsold", U32),
    ("bagtype", U8),
    ("bagslots", U8),
    ("bagsize", U8),
    ("bagwr", U8),
    ("book", U8),
    ("booktype", U8),
    ("filename", Str),
    ("loregroup", I32),
    ("artifactflag", U8),
    ("favor", U32),
    ("fvnodrop", U8),
    ("attack", I32),
    ("haste", I32),
    ("unknown_t18", U32),
    ("unknown_t22", U32),
    ("unknown_t26", I32),
    ("unknown_t30", U32),
    ("unknown_t34", U8),
    ("unknown_t35", U8),
    ("stacksize", U32),
    ("unknown_t40", Raw(80)),
];

const QUATERNARY: &[(&str, Kind)] = &[
    ("scriptfileid", U32),
    ("questitem", U8),
    ("power", U32),
    ("purity", U32),
    ("backstabdmg", U32),
    ("heroic_str", I32),
    ("heroic_int", I32),
    ("heroic_wis", I32),
    ("heroic_agi", I32),
    ("heroic_dex", I32),
    ("heroic_sta", I32),
    ("heroic_cha", I32),
    ("healamt", I32),
    ("spelldmg", I32),
    ("clairvoyance", I32),
];

const EFFECTS: [[(&str, Kind); 11]; 7] = [
    effect!("click"),
    effect!("proc"),
    effect!("worn"),
    effect!("focus"),
    effect!("scroll"),
    effect!("bard"),
    // A seventh effect block after bard. Empty in every item captured.
    effect!("extra"),
];

/// Which layout this is, stored with every record read by it, so records from
/// an older layout can be found and read again from their raw bytes. Change
/// it whenever [`table`] changes.
pub const LAYOUT: &str = "eq-2026-11-30";

/// EverQuest Legends' layout, from captures of its bank, loot and
/// inventory (December 2026) checked against the tooltips read from
/// screenshots of the same items: 641 items agree on every base stat and
/// resist, AC, HP, mana, endurance, the regens, weight, delay and (90
/// weapons) damage; haste matches two screenshots and a click effect's cast
/// time one.
///
/// Since `eql-2026-12-08`: an eighth effect block before the quaternary
/// fields, which had put the heroic stats, heal amount, spell damage and
/// clairvoyance 35 bytes early (the "Benefit: Heroic Strength 2" items now
/// read 2, the trophies their heroics, heal amount and spell damage; the
/// quest flag predicts the tooltip's Quest on 343 of 346 items); eleven
/// augment slots (type 20, Ornamentation, where every screenshot shows
/// one); and the book fields, whose file name moved everything after it in
/// a book.
pub const LAYOUT_LEGENDS: &str = "eql-2026-12-08";

/// Legends sends these as 4-byte integers where EverQuest sends one byte
/// each: the resists and base stats (39 bytes more, found from the stats
/// read off tooltip screenshots), and the three bytes between `delay` and
/// `damage` (9 more, found from where weapons' damage sits).
const WIDENED: [&str; 16] = [
    "cr",
    "dr",
    "pr",
    "mr",
    "fr",
    "svcorruption",
    "astr",
    "asta",
    "aagi",
    "adex",
    "acha",
    "aint",
    "awis",
    "elemdmgtype",
    "elemdmgamt",
    "range",
];

/// Which game's item layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Layout {
    Eq,
    Legends,
}

impl Layout {
    /// Stored with every record read by it; see [`LAYOUT`].
    pub fn name(self) -> &'static str {
        match self {
            Layout::Eq => LAYOUT,
            Layout::Legends => LAYOUT_LEGENDS,
        }
    }

    /// The game the layout belongs to, as records name it.
    pub fn game(self) -> &'static str {
        match self {
            Layout::Eq => "eq",
            Layout::Legends => "eql",
        }
    }

    /// How many bytes later than EverQuest's a field after the stats sits.
    pub fn shift(self) -> usize {
        match self {
            Layout::Eq => 0,
            Layout::Legends => 39,
        }
    }

    pub fn table(self) -> &'static [(&'static str, Kind)] {
        match self {
            Layout::Eq => table(),
            Layout::Legends => {
                static TABLE: std::sync::OnceLock<Vec<(&'static str, Kind)>> =
                    std::sync::OnceLock::new();
                TABLE.get_or_init(legends_table)
            }
        }
    }
}

/// Legends' fields from `augtype` to the augment slots, offsets from the
/// end of the lore text for an item with no charm file. Anchored on:
/// `augrestrict` (-1 at 259).
const LEGENDS_AUG: &[(&str, Kind)] = &[
    ("augtype", U32),
    ("unknown_l12", Raw(12)),
    ("augrestrict", I32),
    ("augdistiller", U32),
];

/// Legends' eleven augment slots, where EverQuest has six. The
/// Ornamentation slot is type 20; the first slot is often a hidden type 7
/// or 4. The Exaltation slots (Focus, Click, Worn, Proc) are not here: they
/// open with an item's grade (+1 to +4), so belong to the copy.
const LEGENDS_AUG_SLOTS: [[(&str, Kind); 3]; 11] = [
    augslot!("1"),
    augslot!("2"),
    augslot!("3"),
    augslot!("4"),
    augslot!("5"),
    augslot!("6"),
    augslot!("7"),
    augslot!("8"),
    augslot!("9"),
    augslot!("10"),
    augslot!("11"),
];

/// Legends' fields from the augment slots to `haste`. Anchored on the bag
/// fields (a trunk's 10 slots, GIANT, 100%), `haste` (36 and 41), and books'
/// file names (`ArteBookSummoner`) after `book` and `booktype`.
const LEGENDS_TO_HASTE: &[(&str, Kind)] = &[
    // Where EverQuest has its five LDoN fields, the same size.
    ("unknown_ldon", Raw(20)),
    ("bagtype", U8),
    ("bagslots", U8),
    ("bagsize", U8),
    ("bagwr", U8),
    ("unknown_l3", Raw(3)),
    ("book", U8),
    ("booktype", U8),
    ("filename", Str),
    ("loregroup", I32),
    ("artifactflag", U8),
    ("favor", U32),
    ("fvnodrop", U8),
    ("attack", I32),
    ("haste", I32),
];

/// EverQuest's table with Legends' differences: see [`LAYOUT_LEGENDS`].
fn legends_table() -> Vec<(&'static str, Kind)> {
    let mut out = Vec::new();
    let mut skipping = false;
    for &(n, k) in table() {
        match n {
            "augtype" => {
                out.extend_from_slice(LEGENDS_AUG);
                for slot in LEGENDS_AUG_SLOTS {
                    out.extend(slot);
                }
                out.extend_from_slice(LEGENDS_TO_HASTE);
                skipping = true;
            }
            // An eighth effect block, -1 on every item captured.
            "scriptfileid" => {
                out.extend(effect!("eighth"));
                out.push((n, k));
            }
            "haste" => skipping = false,
            // 85 bytes between the stack size and the click effect, where
            // EverQuest has 80 (the elixir's 15 s cast time sits 14 bytes
            // after its spell, as in EverQuest).
            "unknown_t40" => out.push((n, Raw(85))),
            _ if skipping => {}
            _ => out.push((n, if WIDENED.contains(&n) { I32 } else { k })),
        }
    }
    out
}

/// Every field of EverQuest's layout, in wire order.
pub fn table() -> &'static [(&'static str, Kind)] {
    static TABLE: std::sync::OnceLock<Vec<(&'static str, Kind)>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = Vec::new();
        t.extend_from_slice(HEAD);
        t.extend_from_slice(MIDDLE);
        for e in EFFECTS {
            t.extend(e);
        }
        t.extend_from_slice(QUATERNARY);
        t
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Field names are lookup keys, so two fields sharing one would hide
    /// the second.
    #[test]
    fn names_are_unique() {
        for t in [Layout::Eq.table(), Layout::Legends.table()] {
            let mut seen = std::collections::HashSet::new();
            for (n, _) in t {
                assert!(seen.insert(*n), "{n} twice");
            }
        }
    }

    /// Legends' offsets, from its captures checked against tooltip
    /// screenshots: the heroic stats after an eighth effect block, eleven
    /// augment slots, the book fields before `haste`.
    #[test]
    fn legends_offsets_match_the_capture() {
        let offsets = offsets(Layout::Legends.table());
        for (name, want) in [
            ("delay", 180),
            ("damage", 193),
            ("itemtype", 205),
            ("augrestrict", 259),
            ("augslot1type", 267),
            ("augslot2type", 273),
            ("augslot11unk", 332),
            ("bagslots", 354),
            ("book", 360),
            ("filename", 362),
            ("haste", 377),
            ("stacksize", 399),
            ("clickeffect", 488),
            ("bardeffect", 663),
            ("extraeffect", 698),
            ("eightheffect", 733),
            ("scriptfileid", 768),
            ("questitem", 772),
            ("heroic_str", 785),
            ("healamt", 813),
            ("clairvoyance", 821),
        ] {
            assert_eq!(offsets[name], want, "{name}");
        }
    }

    /// Where each field starts, from the end of the lore text, for an item
    /// with no charm file, no effect names and no book file name.
    fn offsets(table: &[(&'static str, Kind)]) -> std::collections::HashMap<&'static str, usize> {
        let mut at = 0usize;
        let mut offsets = std::collections::HashMap::new();
        let mut past_lore = false;
        for (name, kind) in table {
            if past_lore {
                offsets.insert(*name, at);
                at += match kind {
                    U8 | I8 => 1,
                    U32 | I32 | F32 => 4,
                    Str => 1,
                    Raw(n) => *n,
                };
            }
            if *name == "lore" {
                past_lore = true;
            }
        }
        offsets
    }

    /// The offsets the capture showed.
    #[test]
    fn fixed_offsets_match_the_capture() {
        let offsets = offsets(table());
        for (name, want) in [
            ("delay", 141),
            ("damage", 145),
            ("itemtype", 157),
            ("augslot1type", 207),
            ("attack", 280),
            ("haste", 284),
            ("stacksize", 306),
            ("clickeffect", 390),
            ("proceffect", 425),
            ("worneffect", 460),
            ("focuseffect", 495),
            ("scrolleffect", 530),
            ("bardeffect", 565),
            ("heroic_str", 652),
            ("healamt", 680),
            ("spelldmg", 684),
            ("clairvoyance", 688),
        ] {
            assert_eq!(offsets[name], want, "{name}");
        }
    }
}
