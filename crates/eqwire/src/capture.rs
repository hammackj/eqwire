//! A capture file, down to the IPv4 UDP datagrams in it.
//!
//! Reads tcpdump's pcap and dumpcap's pcapng, over Ethernet, Linux cooked
//! capture (v1 and v2, what `-i any` writes), raw IP and loopback. IPv6 and
//! IP fragments are counted and skipped: the game's packets fit in one
//! datagram, and its servers are IPv4.

use anyhow::{bail, Context, Result};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{Block, PcapNgReader};
use pcap_file::{DataLink, PcapError};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

/// One UDP datagram.
#[derive(Debug, Clone)]
pub struct Datagram {
    /// Seconds since the Unix epoch.
    pub ts: f64,
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
    pub payload: Vec<u8>,
}

/// What was in the file besides the datagrams that came out of it.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct CaptureStats {
    pub frames: u64,
    pub udp: u64,
    pub not_ipv4: u64,
    pub not_udp: u64,
    pub ip_fragments: u64,
    /// Frames the capture cut short (its snap length), and a final record
    /// the file ends partway through. Not emitted: their payload is
    /// incomplete.
    pub truncated: u64,
    /// IPv4 or UDP headers that contradict themselves: a header length
    /// under 20, a total or UDP length shorter than the headers, a UDP
    /// length past the IP payload.
    pub malformed: u64,
    pub unknown_link: u64,
}

/// An interface of the current pcapng section: its link type and how its
/// timestamps count.
struct Interface {
    link: DataLink,
    ticks_per_second: f64,
    offset_seconds: f64,
}

impl Interface {
    /// `if_tsresol` (default 6, microseconds): the low seven bits are an
    /// exponent, of 10 or, with the top bit set, of 2. `if_tsoffset` is
    /// seconds added to every timestamp.
    fn of(idb: &InterfaceDescriptionBlock) -> Interface {
        let (mut resol, mut offset) = (6u8, 0i64);
        for o in &idb.options {
            match o {
                InterfaceDescriptionOption::IfTsResol(r) => resol = *r,
                // A signed 64-bit field in the format; the crate reads it
                // unsigned.
                InterfaceDescriptionOption::IfTsOffset(x) => offset = *x as i64,
                _ => {}
            }
        }
        let n = i32::from(resol & 0x7f);
        Interface {
            link: idb.linktype,
            ticks_per_second: if resol & 0x80 == 0 {
                10f64.powi(n)
            } else {
                2f64.powi(n)
            },
            offset_seconds: offset as f64,
        }
    }

    /// Seconds since the epoch for a packet's raw timestamp. pcap-file
    /// hands over the raw tick count inside a Duration's nanoseconds.
    fn seconds(&self, raw: std::time::Duration) -> f64 {
        raw.as_nanos() as f64 / self.ticks_per_second + self.offset_seconds
    }
}

/// Whether a read failed because the file ends partway through a record:
/// a capture stopped mid-write, whose records before it are all good.
fn ends_early(e: &PcapError) -> bool {
    matches!(e, PcapError::IoError(io) if io.kind() == std::io::ErrorKind::UnexpectedEof)
}

/// Every IPv4 UDP datagram in `path`, in file order.
pub fn read(path: &Path) -> Result<(Vec<Datagram>, CaptureStats)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    read_from(BufReader::new(file)).with_context(|| format!("reading {}", path.display()))
}

/// [`read`], from any reader: pcapng or pcap, told apart by the first four
/// bytes.
pub fn read_from<R: BufRead>(mut file: R) -> Result<(Vec<Datagram>, CaptureStats)> {
    let head = file.fill_buf().context("reading the file's start")?;
    if head.len() < 4 {
        bail!("too short to be a capture");
    }
    let magic = [head[0], head[1], head[2], head[3]];
    let mut out = Vec::new();
    let mut stats = CaptureStats::default();
    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut r = PcapNgReader::new(file).context("not a readable pcapng file")?;
        // Interface ids count from zero again in every section.
        let mut interfaces: Vec<Interface> = Vec::new();
        while let Some(block) = r.next_block() {
            let block = match block {
                Ok(b) => b,
                Err(e) if ends_early(&e) => {
                    stats.truncated += 1;
                    break;
                }
                Err(e) => return Err(e).context("reading a pcapng block"),
            };
            match block {
                Block::SectionHeader(_) => interfaces.clear(),
                Block::InterfaceDescription(idb) => interfaces.push(Interface::of(&idb)),
                Block::EnhancedPacket(epb) => {
                    let iface = interfaces.get(epb.interface_id as usize);
                    let ts = iface.map_or(0.0, |i| i.seconds(epb.timestamp));
                    frame(iface.map(|i| i.link), &epb.data, ts, &mut out, &mut stats);
                }
                Block::SimplePacket(spb) => {
                    let link = interfaces.first().map(|i| i.link);
                    frame(link, &spb.data, 0.0, &mut out, &mut stats);
                }
                _ => {}
            }
        }
    } else {
        let mut r = PcapReader::new(file).context("not a pcap or pcapng file")?;
        let link = r.header().datalink;
        while let Some(pkt) = r.next_packet() {
            match pkt {
                Ok(pkt) => {
                    let ts = pkt.timestamp.as_secs_f64();
                    frame(Some(link), &pkt.data, ts, &mut out, &mut stats);
                }
                // A capture stopped with ^C may end mid-record. Everything
                // before it is still good. Any other failure is one.
                Err(e) if ends_early(&e) => {
                    stats.truncated += 1;
                    break;
                }
                Err(e) => return Err(e).context("reading the capture"),
            }
        }
    }
    Ok((out, stats))
}

fn frame(
    link: Option<DataLink>,
    data: &[u8],
    ts: f64,
    out: &mut Vec<Datagram>,
    st: &mut CaptureStats,
) {
    st.frames += 1;
    let ip = match link {
        Some(DataLink::ETHERNET) => ethernet(data),
        Some(DataLink::LINUX_SLL) => {
            (data.len() >= 16 && be16(data, 14) == 0x0800).then(|| &data[16..])
        }
        Some(DataLink::LINUX_SLL2) => {
            (data.len() >= 20 && be16(data, 0) == 0x0800).then(|| &data[20..])
        }
        Some(DataLink::RAW) | Some(DataLink::IPV4) => Some(data),
        // BSD loopback: a 4-byte address family in host order; 2 is AF_INET.
        Some(DataLink::NULL) | Some(DataLink::LOOP) => {
            (data.len() >= 4 && (data[0] == 2 || data[3] == 2)).then(|| &data[4..])
        }
        _ => {
            st.unknown_link += 1;
            return;
        }
    };
    let Some(ip) = ip else {
        st.not_ipv4 += 1;
        return;
    };
    match udp(ip) {
        Ok(d) => {
            st.udp += 1;
            out.push(Datagram { ts, ..d });
        }
        Err(Skip::NotIpv4) => st.not_ipv4 += 1,
        Err(Skip::NotUdp) => st.not_udp += 1,
        Err(Skip::Fragment) => st.ip_fragments += 1,
        Err(Skip::Short) => st.truncated += 1,
        Err(Skip::Malformed) => st.malformed += 1,
    }
}

fn ethernet(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 14 {
        return None;
    }
    let (mut kind, mut off) = (be16(data, 12), 14);
    // 802.1Q and 802.1ad tags, possibly stacked.
    while (kind == 0x8100 || kind == 0x88a8) && data.len() >= off + 4 {
        kind = be16(data, off + 2);
        off += 4;
    }
    (kind == 0x0800).then(|| &data[off..])
}

/// A datagram as an IPv4 packet again: the reverse of [`from_ip`], with
/// the checksums left at 0 (nothing that reads it here checks them).
pub fn to_ip(d: &Datagram) -> Vec<u8> {
    let total = 28 + d.payload.len();
    let mut ip = vec![
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0,
        0,
        64,
        17,
        0,
        0,
    ];
    ip.extend(d.src.ip().octets());
    ip.extend(d.dst.ip().octets());
    ip.extend(d.src.port().to_be_bytes());
    ip.extend(d.dst.port().to_be_bytes());
    ip.extend(((8 + d.payload.len()) as u16).to_be_bytes());
    ip.extend([0, 0]);
    ip.extend(&d.payload);
    ip
}

/// The UDP datagram in a raw IPv4 packet, or `None` for anything else
/// (another protocol, a fragment, a short packet). For live capture, which
/// hands over IP packets without a link layer.
pub fn from_ip(ts: f64, ip: &[u8]) -> Option<Datagram> {
    udp(ip).ok().map(|d| Datagram { ts, ..d })
}

enum Skip {
    NotIpv4,
    NotUdp,
    Fragment,
    /// Cut short by the capture.
    Short,
    /// Headers that contradict themselves.
    Malformed,
}

fn udp(ip: &[u8]) -> Result<Datagram, Skip> {
    if ip.len() < 20 || ip[0] >> 4 != 4 {
        return Err(Skip::NotIpv4);
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ip[9] != 17 {
        return Err(Skip::NotUdp);
    }
    let frag = be16(ip, 6);
    if frag & 0x3fff != 0 {
        return Err(Skip::Fragment);
    }
    // What the packet says about itself, checked rather than clamped: a
    // datagram is emitted whole or not at all.
    let total = be16(ip, 2) as usize;
    if ihl < 20 || total < ihl + 8 {
        return Err(Skip::Malformed);
    }
    // Longer than what was captured: the capture's snap length cut it.
    // (Shorter is fine: an Ethernet frame pads a small packet.)
    if total > ip.len() {
        return Err(Skip::Short);
    }
    let u = &ip[ihl..total];
    let len = be16(u, 4) as usize;
    if len < 8 || len > u.len() {
        return Err(Skip::Malformed);
    }
    let addr = |o: usize| Ipv4Addr::new(ip[o], ip[o + 1], ip[o + 2], ip[o + 3]);
    Ok(Datagram {
        ts: 0.0,
        src: SocketAddrV4::new(addr(12), be16(u, 0)),
        dst: SocketAddrV4::new(addr(16), be16(u, 2)),
        payload: u[8..len].to_vec(),
    })
}

fn be16(d: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([d[o], d[o + 1]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
    use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
    use pcap_file::pcapng::blocks::section_header::SectionHeaderBlock;
    use pcap_file::pcapng::PcapNgWriter;
    use std::borrow::Cow;
    use std::time::Duration;

    fn dgram(payload: &[u8]) -> Datagram {
        Datagram {
            ts: 0.0,
            src: "10.0.0.1:5998".parse().unwrap(),
            dst: "10.0.0.2:61000".parse().unwrap(),
            payload: payload.to_vec(),
        }
    }

    fn skip(ip: &[u8]) -> &'static str {
        match udp(ip) {
            Ok(_) => "ok",
            Err(Skip::NotIpv4) => "not ipv4",
            Err(Skip::NotUdp) => "not udp",
            Err(Skip::Fragment) => "fragment",
            Err(Skip::Short) => "short",
            Err(Skip::Malformed) => "malformed",
        }
    }

    #[test]
    fn a_valid_datagram_comes_out_whole() {
        let ip = to_ip(&dgram(b"hello"));
        let d = udp(&ip).ok().unwrap();
        assert_eq!(d.payload, b"hello");
        assert_eq!(d.src.port(), 5998);
        // Ethernet pads a small frame; the padding is not payload.
        let mut padded = ip.clone();
        padded.extend([0u8; 12]);
        assert_eq!(udp(&padded).ok().unwrap().payload, b"hello");
    }

    #[test]
    fn headers_that_contradict_themselves_are_malformed() {
        let good = to_ip(&dgram(b"hello"));
        let mut ihl = good.clone();
        ihl[0] = 0x44; // a 16-byte IP header
        assert_eq!(skip(&ihl), "malformed");
        let mut total = good.clone();
        total[2..4].copy_from_slice(&20u16.to_be_bytes()); // no room for UDP
        assert_eq!(skip(&total), "malformed");
        let mut long = good.clone();
        long[24..26].copy_from_slice(&200u16.to_be_bytes()); // UDP past IP
        assert_eq!(skip(&long), "malformed");
        let mut short = good.clone();
        short[24..26].copy_from_slice(&4u16.to_be_bytes()); // under 8
        assert_eq!(skip(&short), "malformed");
    }

    /// A snap length that cut the packet: counted as truncated, and the
    /// incomplete payload is not emitted.
    #[test]
    fn a_packet_the_capture_cut_short_is_not_emitted() {
        let ip = to_ip(&dgram(b"hello world"));
        assert_eq!(skip(&ip[..ip.len() - 3]), "short");
    }

    fn raw_pcap(payloads: &[&[u8]]) -> Vec<u8> {
        let header = PcapHeader {
            datalink: DataLink::RAW,
            ..Default::default()
        };
        let mut w = PcapWriter::with_header(Vec::new(), header).unwrap();
        for (i, p) in payloads.iter().enumerate() {
            let ip = to_ip(&dgram(p));
            w.write_packet(&PcapPacket::new(
                Duration::from_secs(1_700_000_000 + i as u64),
                ip.len() as u32,
                &ip,
            ))
            .unwrap();
        }
        w.into_writer()
    }

    /// A capture stopped mid-record keeps everything before it.
    #[test]
    fn a_final_record_cut_off_is_truncation_not_failure() {
        let mut file = raw_pcap(&[b"one", b"two", b"three"]);
        file.truncate(file.len() - 5);
        let (out, st) = read_from(&file[..]).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(st.truncated, 1);
        assert_eq!(out[1].ts, 1_700_000_001.0);
    }

    /// A reader that fails after its first `n` bytes.
    struct Failing<'a>(&'a [u8], usize);

    impl std::io::Read for Failing<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.1 == 0 {
                return Err(std::io::Error::other("disk on fire"));
            }
            let n = buf.len().min(self.1).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            self.1 -= n;
            Ok(n)
        }
    }

    /// Any other failure after a good record is an error, not a short file.
    #[test]
    fn an_io_error_after_a_good_record_is_reported() {
        let file = raw_pcap(&[b"one", b"two", b"three"]);
        // The header and the first record, then the disk fails.
        let first = 24 + 16 + to_ip(&dgram(b"one")).len();
        let r = BufReader::with_capacity(first, Failing(&file, first));
        let e = read_from(r).unwrap_err();
        assert!(format!("{e:#}").contains("disk on fire"), "{e:#}");
    }

    fn idb(link: DataLink, options: Vec<InterfaceDescriptionOption<'static>>) -> Block<'static> {
        Block::InterfaceDescription(InterfaceDescriptionBlock {
            linktype: link,
            snaplen: 0,
            options,
        })
    }

    fn epb(ticks: u64, data: Vec<u8>) -> Block<'static> {
        Block::EnhancedPacket(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_nanos(ticks),
            original_len: data.len() as u32,
            data: Cow::Owned(data),
            options: vec![],
        })
    }

    /// Two sections, each with its own interface 0 of a different link
    /// type and timestamp resolution: each packet is read with its own
    /// section's interface, and its time in seconds.
    #[test]
    fn each_pcapng_section_has_its_own_interfaces_and_clock() {
        let mut eth = vec![0u8; 12];
        eth.extend([0x08, 0x00]);
        eth.extend(to_ip(&dgram(b"first")));
        let mut w = PcapNgWriter::new(Vec::new()).unwrap();
        // Microseconds, by default.
        w.write_block(&idb(DataLink::ETHERNET, vec![])).unwrap();
        w.write_block(&epb(1_700_000_000_250_000, eth)).unwrap();
        w.write_block(&Block::SectionHeader(SectionHeaderBlock::default()))
            .unwrap();
        // Nanoseconds, and an offset of 100 seconds.
        w.write_block(&idb(
            DataLink::RAW,
            vec![
                InterfaceDescriptionOption::IfTsResol(9),
                InterfaceDescriptionOption::IfTsOffset(100),
            ],
        ))
        .unwrap();
        w.write_block(&epb(1_699_999_900_500_000_000, to_ip(&dgram(b"second"))))
            .unwrap();
        let file = w.into_inner();
        let (out, st) = read_from(&file[..]).unwrap();
        assert_eq!((st.unknown_link, st.not_ipv4), (0, 0));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].payload, b"first");
        assert_eq!(out[0].ts, 1_700_000_000.25);
        assert_eq!(out[1].payload, b"second");
        assert_eq!(out[1].ts, 1_700_000_000.5);
    }

    /// A binary resolution: 2^-10 seconds a tick.
    #[test]
    fn a_power_of_two_resolution_is_read_as_one() {
        let mut w = PcapNgWriter::new(Vec::new()).unwrap();
        w.write_block(&idb(
            DataLink::RAW,
            vec![InterfaceDescriptionOption::IfTsResol(0x80 | 10)],
        ))
        .unwrap();
        w.write_block(&epb(3 * 1024 + 512, to_ip(&dgram(b"x"))))
            .unwrap();
        let (out, _) = read_from(&w.into_inner()[..]).unwrap();
        assert_eq!(out[0].ts, 3.5);
    }
}
