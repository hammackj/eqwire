//! The event calendar: every event the game knows (bonuses, holidays, raid
//! tier and progression server unlocks), and when each is on.
//!
//! Both come at login (EverQuest, December 2026), from the world server;
//! the calendar window asks for nothing more when opened.
//!
//! The events, opcode [`EVENTS`]: a count (u32), then per event:
//!
//! | what                                                                |
//! |---------------------------------------------------------------------|
//! | id (u32), name (NUL-terminated)                                      |
//! | a small number (u32; 0 for most), a linked event id (u32), a category (u32: 4492 for the progression unlocks), 0 or 1 (u32), an id (u32: the event's own for most, the link for some) |
//! | two flags (u8), an image file (NUL-terminated; empty for most)       |
//! | a number of seconds (u32; 0 for most), a flag (u8), two numbers (i32; -1 for most), an id (u32: the link for most), a number (u32), 16 bytes of 0xff |
//!
//! then a second table not read: a count and 20 bytes per entry, each
//! starting with an event id.
//!
//! The schedule, opcode [`SCHEDULE`]: a u32 (1793), a u8 0, the time zone
//! its hours are in (`PST8PDT`, NUL-terminated), a count (u32), then 68
//! bytes per entry, all i32:
//!
//! | what                                                                |
//! |---------------------------------------------------------------------|
//! | the entry's id                                                       |
//! | start: year since 1900 (-1 every year), month (0 January), first day, last day, weekday (-1 none), hour |
//! | end: the same six                                                    |
//! | two numbers (0 for most; -14 or -21 on some yearly holidays)          |
//! | the event's id, a kind (1; 3 for the hot zone seasons)               |
//!
//! A day is fixed when the weekday is -1 (the first and last day are then
//! the same); otherwise it is the day of that weekday from the first day to
//! the last (which may run into the next month: 26 to 2). The weekday's
//! numbering is not confirmed. Read on 2026-12-07 against the calendar
//! window: Frostfell is every year from December 3 00:00 to January 7
//! 23:00 Pacific, which the window showed in Central time as December 3
//! 2 AM to January 8 1 AM; Fangbreaker's PoR unlock is 2026-12-10, 14:00
//! to 20:00. 574 entries, 633 events, each read to its last byte.

use serde::Serialize;

/// The event list.
pub const EVENTS: u16 = 0xa75a;
/// The schedule.
pub const SCHEDULE: u16 = 0xd675;
/// The event records' layout.
pub const EVENT_LAYOUT: &str = "event-2026-12-07";
/// The calendar records' layout.
pub const CALENDAR_LAYOUT: &str = "calendar-2026-12-07";

/// One event the calendar can show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Event {
    pub id: u32,
    pub name: String,
    /// 4492 for the progression servers' unlocks.
    pub category: u32,
    /// Another event this one belongs with, when not itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<u32>,
    /// An image the game shows with it (`movement_tips.jpg`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
}

impl Event {
    pub fn key(&self) -> String {
        self.id.to_string()
    }
}

/// When an entry starts or ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct When {
    /// Absent for every year.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub year: Option<i32>,
    /// 1 January .. 12 December.
    pub month: u8,
    /// The day; with `weekday`, the first day it may fall on.
    pub day: u8,
    /// With `weekday`, the last day it may fall on (may be in the next
    /// month: 26 to 2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub day_to: Option<u8>,
    /// The day of the week it falls on, as sent; its numbering is not
    /// confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weekday: Option<u8>,
    /// In the schedule's time zone; past 23 runs into the next day (24
    /// to 29 seen, on 2019 entries).
    pub hour: u8,
}

/// One entry of the schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub id: u32,
    pub event: u32,
    /// The event's name, when the event list came in the same capture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The time zone the hours are in: `PST8PDT`.
    pub tz: String,
    pub start: When,
    pub end: When,
    pub kind: i32,
    /// Two numbers not understood, when not both 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown: Option<[i32; 2]>,
}

impl Entry {
    pub fn key(&self) -> String {
        self.id.to_string()
    }

    pub fn name(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("event {}", self.event),
        }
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
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn cstr(&mut self) -> Option<String> {
        let end = self.at + self.b.get(self.at..)?.iter().position(|&c| c == 0)?;
        let s = &self.b[self.at..end];
        if !s.iter().all(|c| (0x20..0x7f).contains(c)) {
            return None;
        }
        self.at = end + 1;
        Some(String::from_utf8_lossy(s).into_owned())
    }
}

/// The events in an event list message; None for anything not laid out as
/// one.
pub fn parse_events(b: &[u8]) -> Option<Vec<Event>> {
    let mut r = Reader { b, at: 0 };
    let n = r.u32()? as usize;
    if n == 0 || n > 5000 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let id = r.u32()?;
        let name = r.cstr()?;
        let (_small, link, category, zero, _other) =
            (r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        let (_, _) = (r.u8()?, r.u8()?);
        let image = r.cstr()?;
        let (_seconds, _flag, _a, _b) = (r.u32()?, r.u8()?, r.i32()?, r.i32()?);
        let (_link_again, _number) = (r.u32()?, r.u32()?);
        let tail = (r.i32()?, r.i32()?, r.i32()?, r.i32()?);
        if name.is_empty() || zero > 1 || tail != (-1, -1, -1, -1) {
            return None;
        }
        out.push(Event {
            id,
            name,
            category,
            link: (link != id).then_some(link),
            image: (!image.is_empty()).then_some(image),
        });
    }
    // The second table: a count and 20 bytes each.
    let m = r.u32()? as usize;
    (r.at + m * 20 == b.len()).then_some(out)
}

fn when(w: &[i32]) -> Option<When> {
    let [year, month, day, day_to, weekday, hour] = w else {
        return None;
    };
    let ok = (*year == -1 || (0..300).contains(year))
        && (0..12).contains(month)
        && (1..=31).contains(day)
        && (1..=31).contains(day_to)
        && (-1..7).contains(weekday)
        && (0..48).contains(hour)
        && (*weekday != -1 || day == day_to);
    ok.then(|| When {
        year: (*year >= 0).then_some(1900 + year),
        month: *month as u8 + 1,
        day: *day as u8,
        day_to: (*weekday >= 0).then_some(*day_to as u8),
        weekday: (*weekday >= 0).then_some(*weekday as u8),
        hour: *hour as u8,
    })
}

/// The time zone and entries in a schedule message; None for anything not
/// laid out as one.
pub fn parse_schedule(b: &[u8]) -> Option<(String, Vec<Entry>)> {
    let mut r = Reader { b, at: 0 };
    let _version = r.u32()?;
    if r.u8()? != 0 {
        return None;
    }
    let tz = r.cstr()?;
    if tz.is_empty() || tz.len() > 64 {
        return None;
    }
    let n = r.u32()? as usize;
    if r.at + n * 68 != b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let w: Vec<i32> = (0..17).map(|_| r.i32()).collect::<Option<_>>()?;
        out.push(Entry {
            id: w[0] as u32,
            event: w[15] as u32,
            name: None,
            tz: tz.clone(),
            start: when(&w[1..7])?,
            end: when(&w[7..13])?,
            kind: w[16],
            unknown: (w[13] != 0 || w[14] != 0).then_some([w[13], w[14]]),
        });
    }
    Some((tz, out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An event list with `events` (id, name, link) and an empty second
    /// table.
    pub(crate) fn events_bytes(events: &[(u32, &str, u32)]) -> Vec<u8> {
        let mut b = (events.len() as u32).to_le_bytes().to_vec();
        for (id, name, link) in events {
            b.extend(id.to_le_bytes());
            b.extend(name.as_bytes());
            b.push(0);
            for v in [0u32, *link, 4492, 0, *link] {
                b.extend(v.to_le_bytes());
            }
            b.extend([1, 0, 0]); // two flags, an empty image name
            b.extend(0u32.to_le_bytes());
            b.push(0);
            for v in [-1i32, -1] {
                b.extend(v.to_le_bytes());
            }
            b.extend(link.to_le_bytes());
            b.extend(1u32.to_le_bytes());
            b.extend([0xff; 16]);
        }
        b.extend(0u32.to_le_bytes());
        b
    }

    /// A schedule of `entries`, each its 17 numbers.
    pub(crate) fn schedule_bytes(entries: &[[i32; 17]]) -> Vec<u8> {
        let mut b = 1793u32.to_le_bytes().to_vec();
        b.push(0);
        b.extend(b"PST8PDT\0");
        b.extend((entries.len() as u32).to_le_bytes());
        for e in entries {
            for v in e {
                b.extend(v.to_le_bytes());
            }
        }
        b
    }

    /// A yearly event on fixed days, as the made-up Snowfall Fair.
    pub(crate) const FAIR: [i32; 17] = [
        1029, -1, 11, 3, 3, -1, 0, -1, 0, 7, 7, -1, 23, -14, -14, 5026, 1,
    ];

    #[test]
    fn reads_the_schedule() {
        let one_day = [
            2613, 126, 11, 10, 10, -1, 14, 126, 11, 10, 10, -1, 20, 0, 0, 6611, 1,
        ];
        let floating = [
            1048, -1, 10, 6, 12, 3, 0, -1, 10, 26, 2, 0, 23, -14, -14, 5048, 1,
        ];
        let (tz, e) = parse_schedule(&schedule_bytes(&[FAIR, one_day, floating])).unwrap();
        assert_eq!(tz, "PST8PDT");
        assert_eq!(e.len(), 3);
        let fair = &e[0];
        assert_eq!((fair.event, fair.start.year), (5026, None));
        assert_eq!(
            (fair.start.month, fair.start.day, fair.start.hour),
            (12, 3, 0)
        );
        assert_eq!((fair.end.month, fair.end.day, fair.end.hour), (1, 7, 23));
        assert_eq!(fair.unknown, Some([-14, -14]));
        assert_eq!(e[1].start.year, Some(2026));
        assert_eq!(e[1].unknown, None);
        let f = &e[2].end;
        assert_eq!((f.day, f.day_to, f.weekday), (26, Some(2), Some(0)));
    }

    #[test]
    fn an_hour_past_midnight_runs_into_the_next_day() {
        let late = [
            1513, 119, 9, 17, 17, -1, 18, 119, 9, 17, 17, -1, 24, 0, 0, 5513, 1,
        ];
        let (_, e) = parse_schedule(&schedule_bytes(&[late])).unwrap();
        assert_eq!((e[0].end.day, e[0].end.hour), (17, 24));
    }

    #[test]
    fn a_schedule_must_fill_its_message() {
        let b = schedule_bytes(&[FAIR]);
        assert!(parse_schedule(&b[..b.len() - 1]).is_none());
        let mut more = b.clone();
        more.push(0);
        assert!(parse_schedule(&more).is_none());
        // A month past December is not a date.
        let mut bad = FAIR;
        bad[2] = 12;
        assert!(parse_schedule(&schedule_bytes(&[bad])).is_none());
    }

    #[test]
    fn reads_the_events() {
        let b = events_bytes(&[
            (5026, "Snowfall Fair", 5026),
            (1034, "Hot Zones Winter", 6000),
        ]);
        let e = parse_events(&b).unwrap();
        assert_eq!(e[0].name, "Snowfall Fair");
        assert_eq!((e[0].link, e[0].category), (None, 4492));
        assert_eq!(e[1].link, Some(6000));
        assert!(parse_events(&b[..b.len() - 1]).is_none());
    }
}
