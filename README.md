# eqwire

eqwire reads game data out of EverQuest's and EverQuest Legends' own
network traffic: items, tradeskill recipes, tasks, zones, NPCs and where
they spawn, doors and zone points, zone lines, teleports, AA ranks and the
event calendar. It keeps what it finds in a local SQLite store.

It is passive. It reads traffic the game client has already received, from
a capture file or live, and never sends anything to the game.

> eqwire is an unofficial, independent project. It is not affiliated with,
> endorsed by or supported by Daybreak Game Company or the makers of
> EverQuest. You are responsible for making sure your use of it complies
> with the game's terms of service and the law where you live.

## Building

eqwire is a Rust workspace; build it with a recent stable toolchain:

    cargo build --release

This builds two programs in `target/release/`:

- `eqwire`, the reader and its command line;
- `eqwire-sniff`, the small helper that captures packets live (Linux only).

SQLite is compiled in, so there is nothing else to install.

## Capturing

### To a file

Any pcap or pcapng capture works. Start it **before logging in**, so each
connection's session key is in the file:

    sudo tcpdump -i any -w eq.pcap udp

A zone change opens a new connection, so zoning after the capture starts
also works.

### Live capture (Linux)

Seeing other programs' traffic takes `CAP_NET_RAW`. eqwire keeps that
privilege in `eqwire-sniff`, a few dozen lines that open a packet socket,
drop the privilege and copy UDP packets to their reader. Install it once:

    packaging/install-sniffer.sh            # build, install, grant CAP_NET_RAW (asks for sudo)
    packaging/install-sniffer.sh --remove   # take it away again

It goes to `~/.local/libexec/eqwire/`, because a rebuilt binary loses its
capability. Then:

    eqwire live --game eq                      # EverQuest
    eqwire live --game eql --record captures/  # EverQuest Legends, and keep a recording

`eqwire live` keeps what each packet settles as it arrives (items, recipes,
tasks, zones and spawn points). With `--record DIR` it also writes the
game's conversations (and nothing else the machine sends) to a pcap file,
and reads that file for everything else once the session ends. Ctrl-C ends
a session. `EQWIRE_SNIFF` points at another sniffer, which is how the live
path is tested without the game (`eqwire replay` writes a capture in the
sniffer's format).

## Commands

Reading a capture:

| Command | What it does |
|---|---|
| `eqwire flows <capture> [--all]` | Each conversation and how its decode went |
| `eqwire items <capture> [--json FILE] [--all]` | Items the server sent |
| `eqwire recipes <capture> [--json FILE]` | Tradeskill recipes the server listed |
| `eqwire tasks <capture> [--json FILE]` | Tasks in the journal, with their steps |
| `eqwire npcs <capture> [--json FILE]` | Where NPCs stand, zone by zone |
| `eqwire doors <capture>` | Doors and zone points |
| `eqwire aas <capture>` | AA ranks |
| `eqwire tasklocs <capture>` | Where task steps were done |
| `eqwire taskkills <capture>` | Kills that counted for a task step |
| `eqwire taskwhere <capture> <task id> [unix time...]` | Where one task's steps were done |
| `eqwire trim <capture> <out.pcap>` | Only the game's conversations |
| `eqwire replay <capture>` | The capture in the sniffer's format, at its pace |
| `eqwire grep <capture> <text> [--hex]` | Where decoded packets mention text |
| `eqwire dump <capture> <dir>` | Each decoded packet to a file |
| `eqwire walk <capture> <item id>` | One item, field by field, with offsets |

The store:

| Command | What it does |
|---|---|
| `eqwire collect <capture>... [--game eq\|eql] [--kinds task,zone,...] [--only-new] [--db FILE]` | Keep what captures hold |
| `eqwire live [--game eq\|eql] [--db FILE] [--record DIR]` | Keep what arrives, live (Linux) |
| `eqwire stored [--pending] [--json FILE] [--db FILE]` | What has been kept |
| `eqwire pushed <FILE> [--db FILE]` | Mark records as exported |
| `eqwire reread [--db FILE]` | Read kept records again from their raw copies |

## The store

The store is `~/.local/share/eqwire/collected.sqlite` (`$EQWIRE_DB`, or
`--db FILE`). Each record has a kind (`item`, `recipe`, `task`, `zone`,
`npc`, ...), the game (`eq` or `eql`), a key, the decoded data as JSON, a
raw copy of the bytes it was read from, the layout it was read with, and
how often and when it was seen. Earlier versions of a record are kept when
it changes.

`reread` reads kept records again from their raw copies with the current
layouts, so a decoder fix reaches what was collected before it.

`stored --json` writes records with `{kind, game, key, hash}`; `pushed`
reads such a file back and marks those versions as exported, so
`stored --pending` lists only what has not been exported since.

## What is not collected

A capture is a whole play session. Besides game data it holds your login
traffic, your character's profile, your guild's roster and notes, other
players' names and chat. eqwire never reads or stores any of that: only game
data is kept. A recording made with `--record`, or any capture you make, is
the raw traffic and does hold it, so keep captures to yourself and never
attach them to an issue.

## Further reading

[docs/wire-format.md](docs/wire-format.md) maps the protocol: the session
layer, items, recipes, tasks, spawns, the opcodes seen, and what to do when
a patch moves things.

## License

MIT; see [LICENSE](LICENSE).
