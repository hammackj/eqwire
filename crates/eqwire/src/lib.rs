//! EverQuest items, read from the game's own network traffic.
//!
//! Follows the approach of ItemCollect (2019), the packet collector behind
//! items.sodeq.org. Passive only: it reads a capture of traffic the client
//! already received and never sends anything to the game.
//!
//! Three layers, one module each:
//!
//! * [`capture`]: a pcap or pcapng file, down to IPv4 UDP datagrams.
//! * [`stream`]: EQ's reliable-UDP session layer (CRC, zlib, combined
//!   packets, sequencing, fragments), up to application packets.
//! * [`item`]: finding serialized items inside application packets and
//!   reading their fields with the layout in [`fields`].
//!
//! The session layer has been stable for two decades; the item layout has
//! not, so when items come out wrong after a patch, [`fields`] is the first
//! suspect.

pub mod aa;
pub mod calendar;
pub mod capture;
pub mod collect;
pub mod consider;
pub mod door;
pub mod fields;
pub mod item;
pub mod legends;
pub mod live;
pub mod movement;
pub mod recipe;
pub mod record;
pub mod session;
pub mod spawn;
pub mod stream;
pub mod task;
pub mod taskkill;
pub mod taskloc;
pub mod teleport;
pub mod zoneline;
