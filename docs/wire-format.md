# EverQuest's wire format, as far as eqwire reads it

What a packet capture of live EverQuest holds and how to read it, as worked
out in November 2026 from captures of one account's play: logging in,
zoning, the bank, merchants, a guild hall, the in-game store, and a poison
and a fletching table; and, in December 2026, a Legends session (see
"EverQuest Legends" below). Records are filed under the game given with
`--game` (`eq`, `eql`), and items are read by that game's layout.

The code is the reference for what is implemented; this page is the map,
including the parts nobody has written code for.

| Part | Status | Code |
|---|---|---|
| Capture files (pcap, pcapng) | implemented | `crates/eqwire/src/capture.rs` |
| Live capture (Linux) | implemented | `src/live.rs`, `src/session.rs`, `src/bin/eqwire-sniff.rs`, `src/bin/eqwire/live.rs` |
| Session layer (CRC, zlib, sequencing, fragments) | implemented, 0 CRC failures over 25,721 datagrams | `src/stream.rs` |
| Items | implemented, checked against an item database | `src/item.rs`, `src/fields.rs` |
| Recipes | implemented, checked against a recipe database | `src/recipe.rs` |
| Character profile | partly mapped, no code | this page |
| Everything else | catalogued by opcode only | this page |

## Privacy: what a capture holds

A capture is a whole play session. Besides game data it holds your account's
login traffic, your character's full profile, your guild's roster **with
every member's public and officer notes** (who is whose alt, on which
account), other players' names beside the items they looted, and chat. So:

* Captures stay under `tmp/` and are never committed (`.gitignore` has
  `tmp/`, `*.pcap`, `*.pcapng`) or attached to an issue.
* Nothing derived from the roster, the profile, or other players is to be
  stored, exported or printed by any tool. Only game data (items, recipes and
  later NPCs) is kept.
* Examples on this page are the game's, never a player's.

## Capturing

Live, `eqwire live` reads the traffic itself (README, "Live capture"):
`eqwire-sniff` hands it each UDP packet over a pipe as a frame (u32 LE
length, f64 LE Unix time, the IPv4 packet), and only what is decoded is
stored. `eqwire replay <capture>` writes a capture file in the same
frames, which is how the live path is tested without the game.

To a file, for working on the decoders:

    sudo tcpdump -i any -w tmp/eq.pcap udp

Start it **before logging in**. Each connection's session key arrives in
its first packets; a flow joined later is still decoded (from the first
sequence number seen) but its CRC cannot be checked. A zone change opens a
new connection, so zoning after the capture starts also works.

`eqwire flows <capture>` shows each conversation and how its decode
went; the game ones are the flows with a session key or items. Ports 5998,
9875–9876 and 15900–15910 are other UDP traffic on the machine and are
skipped.

Opcodes below are the ones observed in November 2026. **EverQuest renumbers
application opcodes with patches**, which is why items and recipes are found
by the shape of their bytes, not by opcode. Treat every opcode here as "what
it was", and re-identify by shape and content after a patch.

## The session layer

Big-endian, as EQEmu documents it; the detail is in `stream.rs`. In short:

* First byte 0: a protocol packet, opcode a u16 BE. Otherwise a bare
  application packet.
* `0x01` SessionRequest, `0x02` SessionResponse: the key (u32 BE at 6), how
  many CRC bytes follow every later packet (at 10), and a format byte (at
  11: bit 0 zlib, bit 2 XOR-encoded; live EQ uses zlib only).
* CRC: CRC-32 over the key's four bytes, low byte first, then the packet;
  the low 16 bits, BE, at the end.
* After the opcode, `0x5a` means the rest is zlib, `0xa5` means it is not.
* `0x03` Combined: several protocol packets, each behind a 1-byte length.
* `0x09` Packet and `0x0d` Fragment carry a u16 BE sequence and are taken in
  order; the first fragment of a run carries the total length (u32 BE).
* A finished payload is one application packet, or `0x0019` AppCombined:
  several, each behind a 1-byte length (or `0xff` and a u16 BE length).
* An application packet is a **u16 LE** opcode and its body. An opcode whose
  low byte is 0 is written behind an extra 0 byte.

Each direction of each conversation decodes on its own.

## Items

A serialized item is the same bytes wherever it is sent: in a list of
thousands at login or a single one on a merchant or loot window. Its layout
is the table in `fields.rs`, which says which fields were confirmed against
an item database's catalogue (item by item, 3,620 items) and which carry EQEmu RoF2's
name by position only. The short version:

* It starts with a 16-character serial, the name, the lore text, then a
  u32 model number (`idfile`), and the item id at lore + 8.
* Four strings vary in length and move what follows: name, lore,
  `charmfile`, and each effect's name (filled only for focus effects).
* Bags and other containers end with their contents, each a whole item.
* The values: an item's decoded fields never differed between two
  sightings of it (21,768 sightings of 3,626 items), so a sighting describes
  the item, not the copy.

Found by `item::find`, which tries every offset and accepts a candidate only
if name, id, weight, size, slots, icon, classes, races and levels are all
plausible. That costs nothing on a patch that renumbers opcodes and has not
produced a false item yet.

Where items arrived (one 40-minute session):

| Opcode | Messages | Items | What |
|---|---:|---:|---|
| `f911` | 18 | 15,125 | Inventory and bank at login and zone-in, and other lists |
| `7e9b` | 4 | 3,810 | ~1 MB at each zone-in: worn, shared bank and the like |
| `1c6b` | 6 | 1,566 | Guild hall and housing placed items |
| `ce3d` | 172 | 764 | One or a few at a time: merchant, loot, trade |
| `fb0a` | 53 | 358 | The same, another window |
| `e8bc` | 145 | 145 | Exactly one item each |

Checked item by item against an item database's catalogue: of 3,626
items, 3,365 agree, 87 share a name the database shows another item for,
6 are not in it, and 168 differ only by heroic stats on a stat with no base
value, which the database left out. The capture is right in all 168.

## Recipes

### Opening a container (server, `cf85`)

Clicking a tradeskill container sends its description:

| Offset | Size | Field |
|---:|---:|---|
| 4 | 4 | the container's object id in the zone |
| 12 | 4 | container type (12 poison, 18 fletching) |
| 24 | 4 | the id the recipe messages below use for it |
| 28 | var | name, NUL-terminated (`Guild Poisoncrafting Table`) |

followed by its position and heading as floats.

### Favourites (client, `b129`, 2,008 bytes)

The window sends the favourites it remembers: container type (u32), the
container id (u32), then 500 u32 recipe ids. The server answers with a
recipe message for each.

### Search (client, `a473`)

Container type (u32), container id (u32), minimum trivial (u32), maximum
trivial (u32, 999 for "any"), the search text (NUL-terminated, in a fixed
field), then client-side state the server does not need.

### A recipe (server, `5977`, 84 bytes)

One per favourite or search match. Read by `recipe::parse`.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | container type |
| 4 | 4 | the container id, as the request named it |
| 8 | 4 | how many items the combine takes |
| 12 | 4 | recipe id (the game's) |
| 16 | 4 | trivial |
| 20 | 64 | name, NUL-terminated; what follows the NUL is left-over bytes |

Checked against a recipe database by product name: of 114 recipes
captured, the 98 it has agree on trivial and component count, and 16 are
not in it.

A `87a2` with an empty body follows the list; it looks like "end of
results".

### Components (server, `3b98` in Legends, December 2026)

Selecting a recipe sends its id (client, the same opcode, u32 LE). The
answer is **big-endian**: the recipe id (u32), then ten component slots,
each a u32 item id (0 for an empty slot, the empty ones first) followed,
when not empty, by a u32 icon and the item's name (NUL-terminated); then a
u32 percentage that falls as the trivial rises, the character's chance of
success, which is not kept. An item used twice fills two slots. Read by
`recipe::parse_parts`; for 19 blacksmithing recipes the slots add up to the
recipe message's component count every time. Not yet seen from EverQuest
itself.

Container types are kept by number; those seen with a known skill are 12
(Make Poison), 15 (Baking), 16 (Tailoring: a loom), 17 (Blacksmithing), 18 (Fletching) and 19
(Brewing).

## Tasks

Sent for every task in the journal at login and on every zone (the same
task 8 times in one session), and when one is taken. Two messages, read by
`eqwire::task`, where the field tables are. In EverQuest on
2026-12-01: the description `f3f9`, the steps `2e9b`.

- **Description**: task id, type (1 shared, as missions are; 2 solo), title, time limit, the description text
  and a block of 43 bytes plus any reward text, holding the coin reward
  (copper), the reward items as the game's item links ("Freshman Baker
  Test" gives Freshman Baker Scorecard, 95086) and the level range
  ("A Simple Task - Level 75" reads 71 to 200). In an item link
  (0x12, 91 hex digits, the name, 0x12) the 2nd to 6th hex digits are the
  item id; 12 of 12 links checked against the item itself agreed. The text is the journal
  window's: an introduction, then each step's text as `[n,text]` or
  `[n,m,text]` for text shared by steps n and m, numbered from 1.
- **Step**: task id, step (from 0), kind (2 kill and 13 collect seen; the
  rest by EQEmu's numbering), target name, item name, how many, skills,
  spells, zone ids as text (`"883"`), the step's own text when it has one
  ("Kill Jellyfish") and how many are done. A step the character has not
  reached comes as 25 bytes: kind `0xffffffff` and nothing else, so only
  its text in the description is known.

Strings are length-prefixed (u32 then the bytes, no NUL) in some fields and
NUL-terminated in others; the tables say which. Every task message in the
capture (6 tasks, 16 different step messages) reads to its last byte.

Kept per task: everything above except the journal slot, the time the
character took it and the done count, which are the character's.

`eqwire reread` reads kept tasks again from their raw copies after
the layout changes, without counting it as a sighting.

Not in these messages: who gives the task, and the zone's name (only its
id). The giver is often named in the text ("speak with Senior Apprentice
Mage Sarcrynn").

### Alternate currency rewards

The header's `reward_type` is the id of the alternate currency the task pays,
0 for none; the u32 right after the reward text is the amount. Both Plane of
Love and Plane of Greed missions send 65 and 45, which the game shows as
45 Coveted Scrip; "Chasing What's Not Real" sends 33 and 10. Records carry
`currency: {id, name?, amount}` (layout `task-2026-12-01c`).

## NPC locations (server, spawns `111c`, zone-in)

Read in `crates/eqwire/src/spawn.rs`, which has the field table.
On zoning in, the server sends one message per spawn, then the zone-in
message that names the zone (short name, long name, zero bytes, short
name again, five bytes, the zone id as u16). Spawns are held per session
until the zone-in places them; later spawns (respawns) are placed at once.

A spawn starts with its name ("Channeler_Olaemos00"). From the end of the
name: the spawn id (u32, this zone boot's only), the level at +4, 1 for an
NPC at +21, a count n at +35 followed by n u32s, then 53 bytes on, the
class, four zero bytes, 100, two bytes and the title. From the end of the
message: the position at −95 (z, y, x in the low 19 bits of three u32s,
signed, in eighths; the heading in the low 12 bits of a fourth), 0 at −76,
and at −66 a 16-character tag, all `0` for a spawned NPC.

The patch in late November 2026 moved the position (opcode `a5bf` before,
x and y in the top 19 bits of u32s at −83 and −79, z and heading at −87).
Captures from before it are refused, not misread: see `spawn.rs`.

Each zone-in is also kept as a `zone` record (layout `zone-2026-12-01`,
key the zone id, data `id`, `short`, `name`, `base`): for an instance the
name is the instance's ("Plane of Love: Queen of Thorns") and `base` the
zone it copies (`polove`), whose id the message does not carry.

Records: kind `npc`, layout `npc-2026-12-01`, key
`zone/name_key/round(x)/round(y)`, data `spawn_name`, `name` (as the logs
write it), `name_key` (lowercased), `title`, `class`, `level`, `zone`,
`zone_id`, `x`, `y`, `z` (the wire's order, not `/loc`'s), `heading`.

## The character profile (server, `e284`)

78,906 bytes, sent at login and again at every zone-in. Packed with no
alignment, mostly binary. Mapped so far:

| Offset | What |
|---:|---|
| 0 | 4 bytes that differ in every copy (a checksum, likely) |
| 0x15 | race (u32; 12 Gnome) |
| 0x19 | class (u32; 9 Rogue) |
| 0x23 | bind points: zone id (u32) then x, y, z, heading (f32), repeated per slot |
| ~5,094 | a run of 215 u32: AA or ability ids, `0xff` filled |
| ~7,346 | spell book: a count (1,280) then that many spell ids, −1 for an empty slot |
| ~20,459 | the character's name in a 64-byte field |
| name + ~108 | a save time (u32 Unix seconds; matches each zone-in) |
| name + ~130 | languages: one byte each, 100 when fully learned |
| name + ~164 | position: x, y, z, heading (f32), different each zone |
| ~24,959 | a `^`-separated text list: a version (1), then per alternate currency (most likely) id ^ 1 ^ current ^ total |

Not found yet: level, experience, AA points, money and skills (skills are not
a plain array of u32 values anywhere in it). The quickest way to place them
is two captures a few minutes apart with one known change between them
(a level, spending platinum) and a diff of the two profiles.

Nothing in the profile is game data, and it is not collected.

## Other messages seen

Server to client unless noted. Content judged from the strings in them; none
of these are decoded.

| Opcode | Size | What it looks like | Note |
|---|---:|---|---|
| `4058` | 20,884 | Guild roster with members' notes | **Private**; never stored |
| `4fbf` | ~4,000 | Player names beside item names (loot history?) | Names other players |
| `022f` | 341,405 | The in-game store catalogue (crates, descriptions) | |
| `a300` | 69,766 | Events and news (bonus weekends, tips) | |
| `33ec` | up to 20,808 | The zone's doors and objects (`OBJ_INTDOOR`…) | |
| `695f` | up to 15,619 | NPC names (`Parcel Delivery Liaison`): spawns? | Next to look at for zone markers |
| `b537` | 38,437 | Starts with a time zone name (`PST8PDT`) | |
| `1eaa` | 7,023 | Survey answers ("Yes, I strongly agree") | |
| `954a` | up to 8,412 | Item names with a family name: collections or achievements? | |
| `007d` | 135,165 | A table of ~2,250 60-byte records of small numbers (skill caps?) | No text |
| `9e21` (client), `f8d1` | 18–42 | Movement: positions and headings | Constant |
| `cf85`, `a473`, `b129`, `5977`, `87a2` | | Tradeskill window, above | |

The opcodes above are from before the patch of 2026-12-07. Seen after it
(one login, 248 opcodes):

| Opcode | Size | What it is | Note |
|---|---:|---|---|
| `a75a` | 70,841 | The calendar's event list: 633 events (bonuses, raid tier unlocks, every progression server's unlocks, holidays, login nags), each an id, its name, a category (4492 for the progression unlocks) and flags | **No dates**: the four time fields are `-1` in every event; the dates must come when the calendar window is opened |
| `31c9` | 386,852 | The in-game store catalogue | |
| `c1b1` | up to 2,042 | Task descriptions | Decoded, [`task`] |
| `37fa`, `a4a3`, `313b` | up to 17,126 | Items, singly or in batches; `a4a3` and `313b` carry tribute benefits ("Benefit: Flurry 03", each tier an item) | Decoded by the item search; the lore line is the item's `lore` |
| `e87e` | 8,412 | The account's claim window (`/claim`): a count, then per entry a claim id (u32), a number (1-4, or 998/999: claims left?), u32 1, u8 1, a bundle id (u32), the name (length-prefixed), the item id (u32) and how many a claim gives (u32) | **Private** (what the account owns); never stored |
| `b355` | ~116 | Task steps | Decoded, [`task`] |
| `0a7a`, `13a1`, `add1` | 2,056 | `^`-separated number tables | Not read |
| `92e6` | 14,176 | Housing plot addresses | **Private** |
| `f194`, `eea1`, `f417`, `b3e3`, `e652`, `7c20`, `8cef` | | The character's profile, friends, group, guild message and roster, mail, a trade naming a player | **Private**; never stored |

## EverQuest Legends

From one session (login, killing and looting, the bank and dragon hoard),
December 2026:

* **Session layer:** the same. 0 CRC failures over 13,937 datagrams. Unlike
  live EverQuest, some packets use the XOR encoding (126 of them), which
  `stream.rs` already handled.
* **Items:** the same serialization with two changes, `fields::Layout::Legends`:
  the six resists and seven base stats are 4-byte integers instead of one
  byte each (39 bytes), and so are `elemdmgtype`, `elemdmgamt` and `range`
  (9 more). Checked against the stats read from tooltip screenshots: 641
  items agree on every base stat, resist, AC, HP, mana, endurance, regen,
  weight and delay, and 90 weapons on damage.
* **After `itemtype`:** three more u32 between `augtype` and
  `augrestrict`; ten six-byte entries where EverQuest has six augment
  slots (kept raw, not decoded); the bag fields (8 bags agree with their tooltips on
  slots, size and weight reduction); 20 bytes where EverQuest has 17 for
  book, lore group, favor and attack (kept raw); then `haste` (641 items
  agree, two of them from screenshots) and EverQuest's fields to the stack
  size; 85 bytes where EverQuest has 80; then the effects, as in
  EverQuest (a click's spell, charges and 15 s cast time agree with a
  screenshot).
* An item with no stats, classes or races (books, quest notes) fits both
  layouts, so a capture whose game is not known can misread those; the
  collector reads by the game's layout, and `items` guesses per item.
* **Messages:** none of EverQuest's item opcodes appeared. Items came in
  `25e6` (a list of about 1.2 MB), `4c47` and `6e37` (Legends' benefit
  items, `Benefit: AC 55`), `29ca`, `4ddb` and `69f3` (bank, hoard and
  loot) and `58a0`.
* **Recipes:** the same 84-byte message (`711d` that session); a forge is
  container type 17, blacksmithing.

## Re-deriving after a patch

1. Capture a login, a zone change, the bank and a merchant.
2. `eqwire flows` should show 0 CRC failures. If not, the session
   layer changed; start with `stream.rs`.
3. `eqwire items --json FILE`, compared with known values for the same
   items (tooltips, or an item database). Wholesale disagreement in fields
   after some point means the layout moved: find for each known value the
   one offset every item agrees on. Update `fields.rs` and its
   `LAYOUT` version.
4. `eqwire recipes` on a capture with a tradeskill search; the 84-byte
   shape is checked by its tests.
5. `eqwire grep <capture> <text>` and `walk <capture> <item id>` help
   locate anything else.
