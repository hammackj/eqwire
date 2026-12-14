//! Recording the game's traffic to a pcap file, so a session can be read
//! again later: after a patch, or when something new turns up that nothing
//! decodes yet.
//!
//! Only the game's conversations are written, not everything the machine
//! sends over UDP (DNS, voice chat, other games). A conversation counts as
//! the game's once either of its directions
//!
//! * started with EverQuest's session handshake and then passed a checksum
//!   with its key (a datagram that only looks like a handshake never does),
//!   or
//! * carried something the collector reads (an item, a recipe, a task),
//!   which is how a conversation already open when recording began is
//!   recognised.
//!
//! Until then its datagrams are held back, up to [`HOLD`] per conversation,
//! so the handshake that came first is in the file. What is held for a
//! conversation that never qualifies is dropped, unwritten.
//!
//! The file is classic pcap, link type raw IPv4 (101), which
//! [`crate::capture::read`], tcpdump and Wireshark all read.

use crate::capture::Datagram;
use crate::stream::{Decoder, Flow};
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

/// Datagrams held per undecided conversation before its oldest are dropped.
pub const HOLD: usize = 256;
/// Undecided conversations tracked at once; past this the holds start over.
const CONVERSATIONS: usize = 64;

/// A conversation: a flow and its reverse, as one.
fn conversation(f: Flow) -> Flow {
    f.min(f.reverse())
}

/// Whether an application message holds something the collector reads:
/// an item, a recipe or its components, or a task.
pub fn carries(body: &[u8]) -> bool {
    crate::recipe::parse(body).is_some()
        || crate::recipe::parse_parts(body).is_some()
        || crate::task::parse_description(body).is_some()
        || crate::task::parse_step(body).is_some()
        || !crate::item::find(body).is_empty()
}

/// Whether the decoder has seen `flow`'s conversation pass a keyed checksum.
pub fn keyed_and_decoding(dec: &Decoder, flow: Flow) -> bool {
    [flow, flow.reverse()].iter().any(|f| {
        dec.flow_info(f)
            .is_some_and(|i| i.keyed && i.app_packets > 0)
    })
}

/// Writes pcap: a 24-byte file header, then per packet a 16-byte header and
/// the IPv4 packet.
pub struct Recorder<W: Write> {
    out: W,
    game: HashSet<Flow>,
    held: HashMap<Flow, Vec<(f64, Vec<u8>)>>,
    pub written: u64,
    pub bytes: u64,
}

impl<W: Write> Recorder<W> {
    pub fn new(mut out: W) -> io::Result<Recorder<W>> {
        out.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
        out.write_all(&2u16.to_le_bytes())?;
        out.write_all(&4u16.to_le_bytes())?;
        out.write_all(&[0; 8])?; // time zone, accuracy
        out.write_all(&65_535u32.to_le_bytes())?;
        out.write_all(&101u32.to_le_bytes())?; // LINKTYPE_RAW
        Ok(Recorder {
            out,
            game: HashSet::new(),
            held: HashMap::new(),
            written: 0,
            bytes: 24,
        })
    }

    /// One datagram, and whether its conversation is (now known to be) the
    /// game's. `ip` is the whole IPv4 packet `d` came from.
    pub fn offer(&mut self, d: &Datagram, ip: &[u8], is_game: bool) -> io::Result<()> {
        let c = conversation(Flow {
            src: d.src,
            dst: d.dst,
        });
        if is_game && self.game.insert(c) {
            for (ts, held) in self.held.remove(&c).unwrap_or_default() {
                self.write(ts, &held)?;
            }
        }
        if self.game.contains(&c) {
            return self.write(d.ts, ip);
        }
        if self.held.len() >= CONVERSATIONS && !self.held.contains_key(&c) {
            self.held.clear();
        }
        let h = self.held.entry(c).or_default();
        if h.len() >= HOLD {
            h.remove(0);
        }
        h.push((d.ts, ip.to_vec()));
        Ok(())
    }

    fn write(&mut self, ts: f64, ip: &[u8]) -> io::Result<()> {
        let secs = ts.max(0.0).floor();
        let micros = ((ts.max(0.0) - secs) * 1e6).round().min(999_999.0);
        self.out.write_all(&(secs as u32).to_le_bytes())?;
        self.out.write_all(&(micros as u32).to_le_bytes())?;
        self.out.write_all(&(ip.len() as u32).to_le_bytes())?;
        self.out.write_all(&(ip.len() as u32).to_le_bytes())?;
        self.out.write_all(ip)?;
        self.written += 1;
        self.bytes += 16 + ip.len() as u64;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    /// The conversations written so far.
    pub fn conversations(&self) -> usize {
        self.game.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture;

    fn packet(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 28 + payload.len();
        let mut p = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0x40,
            0,
            64,
            17,
            0,
            0,
        ];
        // The client (10.0.0.1) has the high port; replies come from the server.
        if sport > dport {
            p.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        } else {
            p.extend([10, 0, 0, 2, 10, 0, 0, 1]);
        }
        p.extend(sport.to_be_bytes());
        p.extend(dport.to_be_bytes());
        p.extend(((8 + payload.len()) as u16).to_be_bytes());
        p.extend([0, 0]);
        p.extend(payload);
        p
    }

    #[test]
    fn only_the_games_conversations_are_written_handshake_first() {
        let mut file = Vec::new();
        let mut r = Recorder::new(&mut file).unwrap();
        let game = [
            packet(51000, 7000, b"\0\x01hello"),
            packet(7000, 51000, b"\0\x02key"),
            packet(51000, 7000, b"data"),
        ];
        let other = packet(53000, 53, b"dns?");
        for (i, ip) in game.iter().enumerate() {
            let d = capture::from_ip(i as f64 + 0.25, ip).unwrap();
            r.offer(&d, ip, i == 2).unwrap();
            let o = capture::from_ip(i as f64, &other).unwrap();
            r.offer(&o, &other, false).unwrap();
        }
        assert_eq!((r.written, r.conversations()), (3, 1));
        drop(r);
        let dir = std::env::temp_dir().join(format!("eqwire-record-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.pcap");
        std::fs::write(&path, &file).unwrap();
        let (read, _) = capture::read(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = read
            .iter()
            .map(|d| (d.ts, d.dst.port(), d.payload.clone()))
            .collect();
        assert_eq!(
            got,
            [
                (0.25, 7000, b"\0\x01hello".to_vec()),
                (1.25, 51000, b"\0\x02key".to_vec()),
                (2.25, 7000, b"data".to_vec())
            ]
        );
    }

    #[test]
    fn a_hold_keeps_only_the_latest() {
        let mut file = Vec::new();
        let mut r = Recorder::new(&mut file).unwrap();
        let ip = packet(2, 1, b"x");
        let d = capture::from_ip(0.0, &ip).unwrap();
        for _ in 0..HOLD + 10 {
            r.offer(&d, &ip, false).unwrap();
        }
        r.offer(&d, &ip, true).unwrap();
        assert_eq!(r.written as usize, HOLD + 1);
    }
}
