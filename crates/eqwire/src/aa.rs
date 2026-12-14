//! Alternate advancement abilities: one rank each, as the server sends
//! them at login.
//!
//! EverQuest, December 2026: opcode [`AA`], one message per rank. A
//! character is sent, for every AA its class can see, the rank it has and,
//! when it has not reached the top, the next one; lower and further ranks
//! are never sent, so a ladder fills in across characters and purchases.
//! The names and descriptions are not sent: the two string ids index the
//! game's own `dbstr_us.txt` (type 1 the name, type 4 the description), as
//! does every rank's own description there.
//!
//! The layout is ShowEQ's and EQEmu's `SendAA_Struct` as this patch has it
//! (all little-endian):
//!
//! | where | what                                                     |
//! |------:|----------------------------------------------------------|
//! | 0     | the rank's id (u32)                                       |
//! | 4     | 1 (u8)                                                    |
//! | 5, 9  | hotkey string ids (i32; -1 none)                          |
//! | 13    | name string id (i32)                                      |
//! | 17    | description string id (i32)                               |
//! | 21    | level required (u32)                                      |
//! | 25    | cost in points (u32)                                      |
//! | 29    | order in the window (u32)                                 |
//! | 33    | this rank's number (u32), from 1                          |
//! | 37    | prerequisite AAs: a count, then that many ids (i32)       |
//! |       | their ranks needed: a count, then that many (u32)         |
//! |       | type (u32): 1 passive, 2 and 3 seen on activated ones     |
//! |       | spell cast (i32; -1 none)                                 |
//! |       | not read (u32)                                            |
//! |       | reuse timer id (u32)                                      |
//! |       | recast, seconds (u32)                                     |
//! |       | classes (u32 bits; bit n is class n, 1 warrior .. 16 berserker) |
//! |       | top rank (u32)                                            |
//! |       | previous rank's id, next rank's id (i32; -1 none)         |
//! |       | points spent through this rank (u32)                      |
//! |       | 32 bytes not read                                         |
//! |       | effects: a count, then 24 bytes each: SPA, base, base 2, two not read, slot (i32) |
//!
//! Some AAs run past 100 ranks (122 seen). Read on 2026-12-07 from one
//! login: 280 messages, every one read to its
//! last byte; the string ids name Assassin's Premonition (recast 600) and
//! Whisper Step (recast 20) as the rogue's own, and Fear Resistance's rank
//! 3 points back to a rank 2 that was not sent.

use crate::stream::AppPacket;
use serde::Serialize;

/// The AA rank message's opcode.
pub const AA: u16 = 0x6ddb;
/// The record layout.
pub const LAYOUT: &str = "aa-2026-12-07";

/// One effect of a rank.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Effect {
    pub spa: i32,
    pub base: i32,
    pub base2: i32,
    pub slot: i32,
}

/// One rank of an AA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rank {
    pub id: u32,
    /// Index into `dbstr_us.txt`, type 1: the AA's name, the same for every
    /// rank of it.
    pub name_sid: i32,
    /// Index into `dbstr_us.txt`, type 4: this rank's description.
    pub desc_sid: i32,
    pub level: u32,
    pub cost: u32,
    pub order: u32,
    pub rank: u32,
    pub max_rank: u32,
    /// Ranks of other AAs needed first: (AA id, rank).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<(i32, u32)>,
    #[serde(rename = "type")]
    pub kind: u32,
    /// The spell it casts; absent for a passive rank.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spell: Option<i32>,
    /// The reuse timer it shares; 0 none.
    pub timer: u32,
    /// Seconds before it can be used again; 0 for a passive rank.
    pub recast: u32,
    /// Bit n set for class n (1 warrior .. 16 berserker).
    pub classes: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<u32>,
    /// Points spent through this rank.
    pub total_cost: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<Effect>,
}

impl Rank {
    /// The classes, by number (1 warrior .. 16 berserker).
    pub fn class_numbers(&self) -> Vec<u8> {
        (1..=16).filter(|n| self.classes & (1 << n) != 0).collect()
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn i32(&mut self) -> Option<i32> {
        let v = i32::from_le_bytes(self.b.get(self.at..self.at + 4)?.try_into().ok()?);
        self.at += 4;
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        self.i32().map(|v| v as u32)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        (self.at + n <= self.b.len()).then(|| self.at += n)
    }
}

fn some(v: i32) -> Option<u32> {
    (v >= 0).then_some(v as u32)
}

/// The AA rank in `p`, if it is one and reads to its last byte.
pub fn parse(p: &AppPacket) -> Option<Rank> {
    if p.opcode != AA {
        return None;
    }
    parse_body(&p.body)
}

/// The AA rank in a message body.
pub fn parse_body(b: &[u8]) -> Option<Rank> {
    if *b.get(4)? != 1 {
        return None;
    }
    let mut r = Reader { b, at: 0 };
    let id = r.u32()?;
    r.at = 5;
    let (_hotkey, _hotkey2) = (r.i32()?, r.i32()?);
    let (name_sid, desc_sid) = (r.i32()?, r.i32()?);
    let (level, cost, order, rank) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    let n = r.u32()? as usize;
    if n > 16 {
        return None;
    }
    let ids: Vec<i32> = (0..n).map(|_| r.i32()).collect::<Option<_>>()?;
    let m = r.u32()? as usize;
    if m != n {
        return None;
    }
    let ranks: Vec<u32> = (0..m).map(|_| r.u32()).collect::<Option<_>>()?;
    let requires = ids
        .into_iter()
        .zip(ranks)
        .filter(|(id, rank)| *id != 0 || *rank != 0)
        .collect();
    let kind = r.u32()?;
    let spell = r.i32()?;
    r.skip(4)?;
    let (timer, recast, classes, max_rank) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
    let (prev, next, total_cost) = (r.i32()?, r.i32()?, r.u32()?);
    r.skip(32)?;
    let count = r.u32()? as usize;
    if count > 64 {
        return None;
    }
    let mut effects = Vec::with_capacity(count);
    for _ in 0..count {
        let (spa, base, base2) = (r.i32()?, r.i32()?, r.i32()?);
        r.skip(8)?;
        let slot = r.i32()?;
        effects.push(Effect {
            spa,
            base,
            base2,
            slot,
        });
    }
    if r.at != b.len() || rank == 0 || rank > max_rank || max_rank > 255 || level > 200 {
        return None;
    }
    Some(Rank {
        id,
        name_sid,
        desc_sid,
        level,
        cost,
        order,
        rank,
        max_rank,
        requires,
        kind,
        spell: (spell > 0).then_some(spell),
        timer,
        recast,
        classes,
        prev: some(prev),
        next: some(next),
        total_cost,
        effects,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A rank laid out as the server sends one; the values are made up.
    pub(crate) fn rank_bytes(effects: &[[i32; 6]]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(900u32.to_le_bytes());
        b.push(1);
        for v in [-1i32, -1, 898, 900] {
            b.extend(v.to_le_bytes());
        }
        for v in [70u32, 5, 12, 3] {
            b.extend(v.to_le_bytes());
        }
        for v in [1i32, 0, 1, 0, 2, 4000, 1, 20, 600, 1 << 9, 5, 899, 901, 12] {
            b.extend(v.to_le_bytes());
        }
        b.extend([0u8; 32]);
        b.extend((effects.len() as u32).to_le_bytes());
        for e in effects {
            for v in e {
                b.extend(v.to_le_bytes());
            }
        }
        b
    }

    #[test]
    fn reads_a_rank() {
        let b = rank_bytes(&[[181, 25, 0, 0, 0, 1]]);
        assert_eq!(b.len(), 153, "the size seen for one effect");
        let r = parse_body(&b).unwrap();
        assert_eq!((r.id, r.name_sid, r.desc_sid), (900, 898, 900));
        assert_eq!((r.level, r.cost, r.rank, r.max_rank), (70, 5, 3, 5));
        assert_eq!((r.spell, r.timer, r.recast), (Some(4000), 20, 600));
        assert_eq!((r.prev, r.next, r.total_cost), (Some(899), Some(901), 12));
        assert_eq!(r.class_numbers(), vec![9]);
        assert!(r.requires.is_empty(), "a 0/0 prerequisite is none");
        assert_eq!(
            r.effects,
            vec![Effect {
                spa: 181,
                base: 25,
                base2: 0,
                slot: 1
            }]
        );
    }

    #[test]
    fn sizes_follow_the_effects() {
        assert_eq!(rank_bytes(&[]).len(), 129);
        assert!(parse_body(&rank_bytes(&[])).unwrap().effects.is_empty());
        let three = rank_bytes(&[[1, 2, 3, 0, 0, 1], [4, 5, 6, 0, 0, 2], [7, 8, 9, 0, 0, 3]]);
        assert_eq!(parse_body(&three).unwrap().effects.len(), 3);
        // A long ladder: rank 98 of 118.
        let mut long = rank_bytes(&[]);
        long[33..37].copy_from_slice(&98u32.to_le_bytes());
        let top = 77; // the top rank, after the prerequisites and the spell fields
        long[top..top + 4].copy_from_slice(&118u32.to_le_bytes());
        assert_eq!(
            parse_body(&long).map(|r| (r.rank, r.max_rank)),
            Some((98, 118))
        );
        // Cut short or run on: not a rank.
        assert!(parse_body(&three[..three.len() - 1]).is_none());
        let mut more = three.clone();
        more.push(0);
        assert!(parse_body(&more).is_none());
    }
}
