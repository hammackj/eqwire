//! Recipes, as the server lists them in a tradeskill container's window.
//!
//! Opening the window sends the server your favourite recipe ids; a search
//! sends the text and trivial range. The server answers either with one
//! message per recipe, 84 bytes:
//!
//! | offset | size | field                                              |
//! |-------:|-----:|----------------------------------------------------|
//! |      0 |    4 | container type (12 poison, 18 fletching seen)      |
//! |      4 |    4 | the open container's id, as the request named it   |
//! |      8 |    4 | components: how many items the combine takes       |
//! |     12 |    4 | recipe id (the game's)                             |
//! |     16 |    4 | trivial                                            |
//! |     20 |   64 | name, NUL-terminated; what follows the NUL is junk |
//!
//! Checked on 2026-11-30 against a recipe database: of 114 captured, the
//! 98 it holds agree on trivial and component count, every one.
//!
//! The message says nothing of *which* components. Selecting a recipe in the
//! window asks for them (the recipe id, u32 LE) and the server answers with
//! [`Parts`], read by [`parse_parts`]: **big-endian**, unlike everything
//! else here:
//!
//! | size | field                                                      |
//! |-----:|------------------------------------------------------------|
//! |    4 | recipe id                                                  |
//! |  10× | a component slot: u32 item id, 0 for an empty slot, and   |
//! |      | when not empty a u32 icon and the item's name (NUL-ended)  |
//! |    4 | a percentage that falls as the trivial rises: the          |
//! |      | character's chance of success, so not kept                 |
//!
//! Empty slots come first; an item used twice fills two slots. Seen in
//! EverQuest Legends (blacksmithing, December 2026), 19 recipes.
//!
//! Like items, recipes are found by shape, not opcode, so a patch that
//! renumbers opcodes does not lose them.

use serde::{Deserialize, Serialize};

pub const SIZE: usize = 84;

/// Stored with each recipe record, as [`crate::fields::LAYOUT`] is with items.
/// Changed when `parts` was added.
pub const LAYOUT: &str = "recipe-2026-12-01";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Recipe {
    pub id: u32,
    pub name: String,
    pub trivial: u32,
    pub components: u32,
    pub container_type: u32,
    /// The skill, where the container type has been seen; `None` otherwise.
    pub skill: Option<&'static str>,
    /// Which items the combine takes, once the recipe has been selected in
    /// the window; empty until then.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub id: u32,
    pub name: String,
    pub count: u32,
}

/// A recipe's components, as the server sends them when one is selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    pub recipe: u32,
    pub parts: Vec<Part>,
}

/// The component list in an app message, if the message is one.
pub fn parse_parts(body: &[u8]) -> Option<Parts> {
    let be = |o: usize| Some(u32::from_be_bytes(body.get(o..o + 4)?.try_into().ok()?));
    let recipe = be(0)?;
    if !(1..10_000_000).contains(&recipe) {
        return None;
    }
    let mut at = 4;
    let mut parts: Vec<Part> = Vec::new();
    for _ in 0..10 {
        let id = be(at)?;
        at += 4;
        if id == 0 {
            continue;
        }
        let icon = be(at)?;
        at += 4;
        let len = body.get(at..)?.iter().position(|&b| b == 0)?;
        let name = &body[at..at + len];
        at += len + 1;
        if id >= 5_000_000
            || !(1..100_000).contains(&icon)
            || name.len() < 2
            || !name.iter().all(|b| (0x20..0x7f).contains(b))
        {
            return None;
        }
        let name = String::from_utf8_lossy(name).into_owned();
        match parts.iter_mut().find(|p| p.id == id) {
            Some(p) => p.count += 1,
            None => parts.push(Part { id, name, count: 1 }),
        }
    }
    // Exactly the success chance left over, and at least one part.
    (at + 4 == body.len() && !parts.is_empty() && be(at)? <= 100).then_some(Parts { recipe, parts })
}

/// Container types seen with a known skill. Others are kept by number.
pub fn skill(container_type: u32) -> Option<&'static str> {
    match container_type {
        12 => Some("Make Poison"),
        // 15 and 19: pies, fillets and bread; ales, porters and wines
        // (EverQuest, December 2026, 100 and 103 recipes).
        15 => Some("Baking"),
        // 16: a loom (Gilded Prayer Cloth, December 2026, confirmed in the
        // game). A sewing kit may have a number of its own, not yet seen.
        16 => Some("Tailoring"),
        17 => Some("Blacksmithing"),
        18 => Some("Fletching"),
        19 => Some("Brewing"),
        // The rest from 983 recipes collected by December 2026, checked
        // against the products a recipe book also lists: 10 by the names
        // alone (Geerlok tools, wire bundles: the tinkering toolbox), which
        // no book shared; 14 a mixing bowl's dough and powders (8 of 8
        // Baking); 20 jewels and cut gems (1 of 1, and every name a
        // jeweller's); 21 the pottery wheel's unfired clay (5 of 5); 22 the
        // kiln's firing (8 of 10 Pottery, the other two products a forge
        // also makes). 54 (ice, three recipes) is not known.
        10 => Some("Tinkering"),
        14 => Some("Baking"),
        20 => Some("Jewelry Making"),
        21 | 22 => Some("Pottery"),
        _ => None,
    }
}

/// The recipe in an app message, if the message is one.
pub fn parse(body: &[u8]) -> Option<Recipe> {
    if body.len() != SIZE {
        return None;
    }
    let u = |o: usize| u32::from_le_bytes(body[o..o + 4].try_into().unwrap());
    let (container_type, components, id, trivial) = (u(0), u(8), u(12), u(16));
    if !(1..=64).contains(&container_type)
        || !(1..=20).contains(&components)
        || !(1..10_000_000).contains(&id)
        || trivial > 1000
    {
        return None;
    }
    let raw = &body[20..];
    let end = raw.iter().position(|&b| b == 0)?;
    let name = &raw[..end];
    if name.len() < 3
        || !name.iter().all(|b| (0x20..0x7f).contains(b))
        || name.iter().filter(|b| b.is_ascii_alphabetic()).count() < 3
    {
        return None;
    }
    Some(Recipe {
        id,
        name: String::from_utf8_lossy(name).into_owned(),
        trivial,
        components,
        container_type,
        skill: skill(container_type),
        parts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u32, comps: u32, id: u32, trivial: u32, name: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [kind, 0x0001_0444, comps, id, trivial] {
            b.extend(v.to_le_bytes());
        }
        let mut n = name.to_vec();
        n.resize(64, 0);
        b.extend(n);
        b
    }

    #[test]
    fn reads_a_recipe_the_way_the_server_sent_one() {
        // Junk after the NUL, as the server leaves it.
        let r = parse(&message(
            12,
            5,
            41608,
            372,
            b"Voidstone Infused Muscimol Extract\0(2)",
        ))
        .unwrap();
        assert_eq!(
            (r.id, r.name.as_str(), r.trivial, r.components, r.skill),
            (
                41608,
                "Voidstone Infused Muscimol Extract",
                372,
                5,
                Some("Make Poison")
            )
        );
    }

    #[test]
    fn reads_a_component_list() {
        // Banded Belt, as Legends sent it: two empty slots shown here (of
        // six), Sheet Metal twice, the mold, the flask, then 86 (%).
        let mut b = 1258u32.to_be_bytes().to_vec();
        b.extend([0; 24]);
        for (id, icon, name) in [
            (12003u32, 1036u32, &b"Sheet Metal"[..]),
            (12003, 1036, b"Sheet Metal"),
            (12042, 1151, b"Belt Sectional Mold"),
            (13006, 584, b"Water Flask"),
        ] {
            b.extend(id.to_be_bytes());
            b.extend(icon.to_be_bytes());
            b.extend(name);
            b.push(0);
        }
        b.extend(86u32.to_be_bytes());
        let p = parse_parts(&b).unwrap();
        assert_eq!(p.recipe, 1258);
        let got: Vec<_> = p
            .parts
            .iter()
            .map(|p| (p.id, p.name.as_str(), p.count))
            .collect();
        assert_eq!(
            got,
            [
                (12003, "Sheet Metal", 2),
                (12042, "Belt Sectional Mold", 1),
                (13006, "Water Flask", 1)
            ]
        );
        // One byte more or less is something else.
        assert!(parse_parts(&b[..b.len() - 1]).is_none());
        b.push(0);
        assert!(parse_parts(&b).is_none());
        assert!(parse_parts(&[0; 48]).is_none());
    }

    #[test]
    fn other_84_byte_messages_are_not_recipes() {
        assert!(parse(&[0; SIZE]).is_none());
        assert!(parse(&message(12, 5, 41608, 5000, b"Too Hard")).is_none());
        assert!(parse(&message(12, 0, 41608, 300, b"No Parts")).is_none());
        assert!(parse(&message(12, 5, 41608, 300, b"\x01\x02\x03\x04")).is_none());
        let mut long = message(18, 2, 1598, 162, b"Fishbone Darts");
        long.push(0);
        assert!(parse(&long).is_none());
    }
}
