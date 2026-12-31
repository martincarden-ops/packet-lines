# Packet Lines
Interactive protocol course for senior network engineers. Plain HTML, CSS and JS: no build, no dependencies. Open index.html.
Inspired by the idea of Protocol Explorer by Dilum Sanjaya. All text, code and design here are original; never copy text or code from that site.

## Files
- `packets.js`: example network (`NODES`), payload helpers (`dns`, `hello`, `tls`, `open3`, `bye`, `rtp`) and the encoder that builds real bytes, lengths and checksums.
- `ionfw.js`: the picture for the `ion-fw` lesson (`fig: 'ionfw'`). `IONFW` holds its rules and path logic, checked by `test.js`.
- `finder.js`: the ION fault finder (#fault-finder). `FAULTS` is the decision tree and `FINDER` draws it. `test.js` walks every path.
- `sheet.js`: the ION command sheet (#ion-commands), made to print on one A4 page. It shares its values with the fault finder. `test.js` checks that each command also stands in a lesson or in the fault finder.
- `scripts.js`: scripts shown in a lesson through `code: { file, title, note, steps: [text], use: [[command, meaning]], info: [[heading, [[name, meaning]]]] }`. The text must equal `tools/<file>`: change both, `test.js` compares them.
- `lessons/*.js`: content only. `app.js`: interface. `style.css`: look. `test.js`: run `node test.js` after every lesson change.

## Lesson format
`{ id, n: name, s: subtitle, c: 'core'|'app'|'sec'|'ent'|'fw'|'sase', L: OSI layer, map, f: {facts}, intro, st: [steps], ops: [3 field notes], cli: [commands], wf: Wireshark filter, q: [question, [right, wrong, wrong], why] }`
- Optional `ref: { title, note, warn?: [warnings shown above the commands], groups: [[heading, [[command, what it tells you]]]] }`: a full-width command reference below the lesson. `plain: 1` makes it a list for decisions, without Copy buttons.
- Optional `fig: 'zones' | 'box'`: an interactive picture from `figures.js`, shown above the map. The zone picture's rule logic (`ZONES`) is checked by `test.js`.
- `map: 'pc-gw-net-web, net-dns'`: the first chain is the main line, later chains branch off. Every sender and receiver must be on it.
- Step: `[title, text, packets]`. Use `[]` for a step with no packet.
- Packet: `[from, to, spec, 'PROTO|what it says', payload, options]`
  - spec: `tcp:443 PA` (flags F S R P A), `udp:53`, `udp:68>67`, `icmp`, `icmp6`, `igmp`, `arp:1`, `arp:2`, `eth:888e`, `llc` (802.3 length instead of a type), `ip:89` (any IP protocol number), `wifi:8000`
  - payload: a string, or fields `[name, value, note, layer]` (layer is optional, for headers inside headers). Value: `'0x…'` hex, a number = bytes we cannot show, `'ck'` = checksum, other text = ASCII
  - options: `src dst ttl mac wait lost seq ack sack win c as smac vlan tos nock peer copy np` (`c` separates two connections on one port; `as` answers in another node's name)

## Middleboxes
Set `gw: 'fw'` on a lesson to name its default gateway. `peer` is the real far end of a connection, `copy: 1` repeats the last segment one hop later, `np` is the client port after NAT, `mss` is the MSS in a SYN (1460 if left out). See `via()` in `lessons/paloalto-ngfw.js`.

## Vendor lessons
Keep the two lines apart: `paloalto-ngfw.js` (group `fw`) is PAN-OS only, `prisma-sase.js` (group `sase`) is ION, Prisma SD-WAN and Prisma Access only. Check claims against docs.paloaltonetworks.com and link the page in `doc: [[title, url]]`. Say when something varies by release.

## Rules
Use documentation addresses and AS numbers only. Short plain sentences, senior level: say how it fails in practice. Never show a real secret.
