// packets.js: the example network, payload helpers, and an encoder that turns a lesson's
// short packet notation into real header bytes. No DOM in here, so Node can test it.
const NODES = {
  pc:   ['Laptop', '10.20.0.15'],      gw:   ['Gateway', '10.20.0.1'],
  sw:   ['Switch', ''],                net:  ['Internet', ''],
  web:  ['Web server', '203.0.113.40'], dns: ['Resolver', '198.51.100.53'],
  root: ['Root DNS', '198.41.0.4'],    tld:  ['.net DNS', '192.5.6.30'],
  auth: ['Zone DNS', '203.0.113.53'],  mail: ['Our mail', '198.51.100.25'],
  mx:   ['Their mail', '203.0.113.25'], nas: ['File server', '10.20.0.50'],
  px:   ['Proxy', '10.20.0.80'],       rp:   ['Edge proxy', '203.0.113.40'],
  app:  ['App server', '10.30.0.21'],  ap:   ['Access point', '10.20.0.2'],
  rad:  ['RADIUS', '10.20.0.60'],      plc:  ['PLC', '10.90.0.10'],
  cam:  ['Camera', '10.20.0.64'],      tv:   ['Set-top box', '10.20.0.31'],
  sip:  ['SIP server', '198.51.100.60'], peer: ['Adam', '203.0.113.77'],
  stun: ['STUN', '198.51.100.34'],     sig:  ['Signalling', '198.51.100.70'],
  live: ['Ingest', '203.0.113.90'],    ntp:  ['Time server', '198.51.100.123'],
  bng:  ['Access server', '192.0.2.1'], vpn: ['VPN gateway', '198.51.100.1'],
  mcast:['TV head-end', '198.51.100.90'],
  r1:   ['ISP AS64496', '192.0.2.129'], r2:  ['Transit AS64500', '192.0.2.130'],
  r3:   ['Hosting AS64511', '192.0.2.134'],
  // Enterprise lessons. Append new nodes at the end: MAC addresses follow this order.
  s1:   ['Switch A', ''], s2: ['Switch B', ''], s3: ['Switch C', ''],
  ra:   ['Router A', '10.0.12.1'], rb: ['Router B', '10.0.12.2'], rc: ['Router C', '10.0.23.2'], rd: ['Router D', '10.0.14.2'],
  g1:   ['Gateway A', '10.20.0.3'], g2: ['Gateway B', '10.20.0.4'],
  pe1:  ['PE 1', '192.0.2.11'], p1: ['P router', '192.0.2.12'], pe2: ['PE 2', '192.0.2.13'], far: ['Site B host', '10.30.0.16'],
  l1:   ['Leaf 1', '10.0.1.11'], sp: ['Spine', '10.0.0.1'], l2: ['Leaf 2', '10.0.2.12'], vm: ['Host B', '10.20.0.16'],
  // Palo Alto NGFW and SASE lessons
  fw:   ['NGFW', '10.20.0.1'], out: ['Outside client', '198.51.100.200'], dmz: ['DMZ server', '10.40.0.10'],
  fa:   ['NGFW A', '10.20.0.1'], f2: ['NGFW B', '10.20.0.1'],
  ion:  ['Branch ION', '10.20.0.1'], dci: ['DC ION', '203.0.113.10'], ctl: ['Controller', '198.51.100.80'],
  isp1: ['Circuit 1', ''], isp2: ['Circuit 2', ''], pa: ['Prisma Access', '203.0.113.200'],
  saas: ['SaaS app', '203.0.113.150'], mob: ['Remote user', '198.51.100.201'], dcfw: ['DC firewall', '198.51.100.1'],
  ocsp: ['OCSP responder', '198.51.100.90'],
  iona: ['ION A', '10.20.0.3'], ionb: ['ION B', '10.20.0.4'], lsw: ['L3 switch', '10.20.255.2'], core: ['DC core', '10.30.0.2'],
  adm:  ['Adam', '10.99.0.50'], mgt: ['MGT port', '10.99.0.10'],
  zc:   ['Connector', '10.30.0.5'], ddns: ['DC DNS', '10.30.0.53'],
  prn:  ['Printer', '10.20.0.70'], nms: ['Monitoring', '10.20.0.90']
};
const PUBLIC_IP = '192.0.2.10'; // the gateway's NAT address

const toBytes = h => (h.replace(/^0x/, '').replace(/[^0-9a-f]/gi, '').match(/../g) || []).map(x => parseInt(x, 16));
const be = (n, w) => Array.from({ length: w }, (_, i) => Math.floor(n / 256 ** (w - 1 - i)) % 256);
const hx = b => '0x' + b.map(x => x.toString(16).padStart(2, '0')).join('');
const ascii = s => [...new TextEncoder().encode(s)];
const ip4 = s => s.split('.').map(Number);
const ip6 = s => {
  const [a, b] = s.split('::'), p = x => x ? x.split(':') : [];
  const l = p(a), r = p(b), mid = b === undefined ? [] : Array(8 - l.length - r.length).fill('0');
  return [...l, ...mid, ...r].flatMap(x => be(parseInt(x, 16), 2));
};
const hash = s => { let h = 2166136261; for (const c of s) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0; return h; };
const macOf = k => [2, 0, 0x5e, 0x10, 0, Object.keys(NODES).indexOf(k) + 1];
const macStr = b => b.map(x => x.toString(16).padStart(2, '0')).join(':');
const checksum = b => { let s = 0; for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) + (b[i + 1] || 0); while (s >> 16) s = (s & 65535) + (s >> 16); return ~s & 65535; };

/* ---------- payload helpers used by lessons ----------
   A payload is a string (split into lines) or a list of [field, value, note].
   value: '0x..' = hex bytes, number = that many bytes we cannot show, 'ck' = checksum, else text. */
const nameHex = n => n === '.' ? [0] : [...n.split('.').flatMap(l => [l.length, ...ascii(l)]), 0];
const RR = { A: 1, NS: 2, MX: 15, AAAA: 28, DS: 43, RRSIG: 46, DNSKEY: 48 };
function dns(q, t = 'A', o = {}) {
  const an = o.an || [], ns = o.ns || [], r = an.length + ns.length > 0;
  const flags = (r ? 0x8000 : 0) + (o.aa ? 0x400 : 0) + (o.iter ? 0 : 0x100) + (r && !o.iter ? 0x80 : 0) + (o.ad ? 0x20 : 0);
  const f = [['Transaction ID', hx(be(hash(q + t) & 65535, 2)), 'Matches a reply to its question'],
    ['Flags', hx(be(flags, 2)), [r ? 'response' : 'query', o.aa && 'authoritative', o.iter ? 'recursion not desired' : 'recursion desired', o.ad && 'AD: validated'].filter(Boolean).join(', ')],
    ['Questions', '0x0001'], ['Answers', hx(be(an.length, 2))], ['Authority', hx(be(ns.length, 2))], ['Additional', o.dok ? '0x0001' : '0x0000'],
    ['Query name', hx(nameHex(q)), q], ['Query type', hx(be(RR[t], 2)), t], ['Query class', '0x0001', 'IN']];
  for (const [type, ttl, rd, owner] of [...an, ...ns]) {
    const d = typeof rd === 'number' ? rd : rd.startsWith('n:') ? nameHex(rd.slice(2)) : rd.startsWith('mx:') ? [0, 10, ...nameHex(rd.slice(3))] : ip4(rd);
    f.push([type + ' owner', owner ? hx(nameHex(owner)) : '0xc00c', owner || 'pointer back to the query name'], [type + ' type', hx(be(RR[type], 2))], [type + ' class', '0x0001'],
      [type + ' TTL', hx(be(ttl, 4)), ttl + ' s'], [type + ' length', hx(be(typeof d === 'number' ? d : d.length, 2))],
      [type + ' data', typeof d === 'number' ? d : hx(d), typeof rd === 'number' ? 'keys, digests or signature' : rd.replace(/^(n|mx):/, '')]);
  }
  if (o.dok) f.push(['EDNS OPT', '0x00002904d0000080000000', 'UDP size 1232, DO bit set: send DNSSEC records']);
  return f;
}
const tls = (n, what = 'Encrypted record') => [['Content type', '0x17', 'Application data (also the TLS 1.3 disguise for handshake)'], ['Legacy version', '0x0303'], ['Record length', hx(be(n, 2)), n + ' bytes'], [what, n, 'Ciphertext plus a 16-byte authentication tag']];
function hello(kind, sni = 'shop.example.net') {
  const name = ascii(sni), n = name.length;
  const ext = kind === 1
    ? [['Extension: server_name', hx([0, 0, ...be(n + 5, 2), ...be(n + 3, 2), 0, ...be(n, 2), ...name]), sni + ', readable on the wire'], ['Extension: supported_versions', '0x002b0003020304', 'TLS 1.3'], ['Extension: key_share', '0x003300260024001d0020', 'X25519'], ['Client public key', 32, 'Fresh for each connection']]
    : [['Extension: supported_versions', '0x002b00020304', 'TLS 1.3 chosen'], ['Extension: key_share', '0x00330024001d0020', 'X25519'], ['Server public key', 32, 'Fresh for each connection']];
  const len = f => typeof f[1] === 'number' ? f[1] : toBytes(f[1]).length, extLen = ext.reduce((s, f) => s + len(f), 0);
  const body = [['Legacy version', '0x0303'], ['Random', 32], ['Session ID', '0x20'], ['Session ID value', 32],
    kind === 1 ? ['Cipher suites', '0x0006130113021303', 'AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305'] : ['Cipher suite', '0x1301', 'TLS_AES_128_GCM_SHA256'],
    ['Compression', kind === 1 ? '0x0100' : '0x00', 'none'], ['Extensions length', hx(be(extLen, 2))], ...ext];
  const bl = body.reduce((s, f) => s + len(f), 0);
  return [['Content type', '0x16', 'Handshake'], ['Record version', kind === 1 ? '0x0301' : '0x0303'], ['Record length', hx(be(bl + 4, 2))],
    ['Handshake type', kind === 1 ? '0x01' : '0x02', kind === 1 ? 'ClientHello' : 'ServerHello'], ['Handshake length', hx(be(bl, 3))], ...body];
}
const open3 = (a, b, port, o) => [[a, b, `tcp:${port} S`, 'TCP|SYN', 0, o], [b, a, `tcp:${port} SA`, 'TCP|SYN, ACK', 0, o], [a, b, `tcp:${port} A`, 'TCP|ACK', 0, o]];
const bye = (a, b, port, o) => [[a, b, `tcp:${port} FA`, 'TCP|FIN, ACK', 0, o], [b, a, `tcp:${port} FA`, 'TCP|FIN, ACK', 0, o], [a, b, `tcp:${port} A`, 'TCP|ACK', 0, o]];
const tlsUp = (a, b, port, sni) => [[a, b, `tcp:${port} PA`, 'TLS|Client Hello', hello(1, sni)], [b, a, `tcp:${port} PA`, 'TLS|Server Hello, then encrypted certificate', [...hello(2), ...tls(1180, 'Encrypted handshake')]], [a, b, `tcp:${port} PA`, 'TLS|Finished', tls(53, 'Encrypted Finished')]];
const rtp = (seq, n = 160, pt = 0) => [['Version and flags', '0x80', 'RTP version 2'], ['Payload type', hx([pt]), pt ? 'dynamic: set by the SDP' : 'PCMU, G.711 mu-law'], ['Sequence number', hx(be(seq, 2)), String(seq)], ['Timestamp', hx(be(seq * 160, 4)), 'Media clock, not wall time'], ['SSRC', '0x5a17c0de', 'Identifies this stream'], ['Media', n]];

/* ---------- encoder ---------- */
function encodeLesson(lesson) {
  const flows = {}, GW = lesson.gw || 'gw'; let time = 0; // GW: the lesson's default gateway
  return lesson.st.flatMap(([, , pk = []], step) => pk.map(p => ({ step, ...encode(p) })));

  function encode([from, to, spec, label, pay, o = {}]) {
    const F = []; let layer = '';
    const add = (name, bytes, value = '', note = '') => F.push({ layer, name, bytes, value: String(value), note });
    const src = o.src || NODES[from][1], dst = o.dst || NODES[to][1];
    const me = o.as || from, you = o.peer || to; // whose connection this is, when a middlebox is in between
    const [kind, rest = ''] = spec.split(':'), v6 = src.includes(':');
    const lan = a => a.startsWith('10.'), net24 = a => a.split('.').slice(0, 3).join('.');
    let sm = macOf(from), dm = macOf(to);
    if (dst === '255.255.255.255' || kind === 'arp' && rest === '1') dm = Array(6).fill(255);
    else if (/^2(2[4-9]|3\d)\./.test(dst)) { const d = ip4(dst); dm = [1, 0, 0x5e, d[1] & 127, d[2], d[3]]; }
    else if (/^ff/.test(dst)) dm = [0x33, 0x33, ...ip6(dst).slice(12)];
    else if (!v6 && kind !== 'arp' && kind !== 'eth' && kind !== 'wifi' && net24(src) !== net24(dst)) {
      if (lan(src) && from !== GW) dm = macOf(GW); else if (lan(dst) && to !== GW) sm = macOf(GW);
    }
    if (o.mac) dm = toBytes(o.mac);
    if (o.smac) sm = toBytes(o.smac);

    // application payload first, because lengths and checksums depend on it
    const P = []; layer = o.layer || label.split('|')[0];
    if (typeof pay === 'string') pay = pay.split(/(?<=\r\n)/).map((l, i) => [i && /^[\w-]+: /.test(l) ? l.split(':')[0] : l === '\r\n' ? 'Blank line' : i ? 'Line ' + (i + 1) : 'First line', l]);
    for (const [name, v, note = '', own] of pay || []) {
      layer = own || o.layer || label.split('|')[0];
      if (v === 0 || v === '') continue;
      if (typeof v === 'number') P.push({ layer, name, bytes: Array(v).fill(null), value: v + ' bytes', note });
      else if (v === 'ck') P.push({ layer, name, bytes: [0, 0], value: '', note, ck: 1 });
      else if (/^0x/.test(v)) P.push({ layer, name, bytes: toBytes(v), value: v.length > 26 ? '' : v, note });
      else P.push({ layer, name, bytes: ascii(v), value: v.trim(), note });
    }
    const flat = L => L.flatMap(f => f.bytes);
    const seal = (f, before) => { const b = flat(before); if (b.includes(null)) { f.bytes = [null, null]; f.value = 'not shown'; f.note = 'Depends on bytes this lesson cannot show'; } else { const c = checksum(b); f.bytes = be(c, 2); f.value = hx(be(c, 2)); f.note = 'Computed from this packet'; } };
    const pseudo = (proto, len) => v6 ? [...ip6(src), ...ip6(dst), ...be(len, 4), 0, 0, 0, proto] : [...ip4(src), ...ip4(dst), 0, proto, ...be(len, 2)];

    let T = [], proto = 0;
    const [ports, fl = ''] = rest.split(' ');
    if (kind === 'tcp' || kind === 'udp') {
      let sp, dp;
      if (ports.includes('>')) [sp, dp] = ports.split('>').map(Number);
      else {
        const key = [me, you].sort().join() + kind + ports + (o.c || '');
        const w = flows[key] ||= { client: me, eph: 49152 + hash(lesson.id + key) % 16000, seq: {}, isn: { [me]: hash(key + me), [you]: hash(key + you) } };
        const eph = o.np || w.eph; // np: client port after NAT
        [sp, dp] = w.client === me ? [eph, +ports] : [+ports, eph];
        o = { ...o, w };
      }
      const L = (name, bytes, value = '', note = '') => { const f = { layer: kind.toUpperCase(), name, bytes, value: String(value), note }; T.push(f); return f; };
      L('Source port', be(sp, 2), sp); L('Destination port', be(dp, 2), dp);
      const plen = flat(P).length;
      if (kind === 'udp') { proto = 17; L('Length', be(plen + 8, 2), plen + 8); const c = L('Checksum', [0, 0]); if (o.nock) c.note = 'Zero: not used, as is normal for VXLAN'; else seal(c, [{ bytes: pseudo(17, plen + 8) }, ...T, ...P]); }
      else {
        proto = 6; const w = o.w, last = o.copy && w.last, rel = last ? last[0] : o.seq ?? w.seq[me] ?? 0, other = last ? last[1] : o.ack ?? w.seq[you] ?? 0; // copy: the same segment, one hop later
        const syn = fl.includes('S'), ackF = fl.includes('A');
        L('Sequence number', be((w.isn[me] + rel) % 2 ** 32, 4), rel, 'Shown relative to the start of the connection');
        L('Acknowledgment', be(ackF ? (w.isn[you] + other) % 2 ** 32 : 0, 4), ackF ? other : 0, ackF ? 'Next byte expected from the other side' : 'Not used yet');
        const opt = syn ? 12 : o.sack ? 12 : 0, bits = [...fl].reduce((s, c) => s + { F: 1, S: 2, R: 4, P: 8, A: 16 }[c], 0);
        L('Header length', [(20 + opt) / 4 << 4], 20 + opt + ' bytes');
        L('Flags', [bits], [...fl].map(c => ({ F: 'FIN', S: 'SYN', R: 'RST', P: 'PSH', A: 'ACK' }[c])).join(', '));
        L('Window', be(o.win ?? 64240, 2), o.win ?? 64240, syn ? 'Never scaled in a SYN' : 'Multiply by the scale agreed in the SYN');
        const c = L('Checksum', [0, 0]); L('Urgent pointer', [0, 0], 0);
        if (syn) { L('Option: MSS', [2, 4, ...be(o.mss || 1460, 2)], o.mss || 1460); L('Option: window scale', [1, 3, 3, 7], 'x128'); L('Option: SACK permitted', [1, 1, 4, 2], 'yes'); }
        else if (o.sack) L('Option: SACK', [1, 1, 5, 10, ...o.sack.flatMap(x => be((w.isn[you] + x) % 2 ** 32, 4))], o.sack.join(' to '), 'Bytes received beyond the gap');
        seal(c, [{ bytes: pseudo(6, plen + 20 + opt) }, ...T, ...P]);
        w.last = [rel, other];
        if (o.seq === undefined && !last) w.seq[me] = rel + plen + (syn || fl.includes('F') ? 1 : 0);
        if (!label.includes('|') || label.startsWith('TCP|')) label += ` Seq=${rel}` + (ackF ? ` Ack=${other}` : '') + (plen ? ` Len=${plen}` : '');
      }
    } else proto = { icmp: 1, igmp: 2, esp: 50, icmp6: 58, ip: +rest }[kind] || 0;
    const ck = P.find(f => f.ck);
    if (ck) seal(ck, proto === 58 || proto === 112 ? [{ bytes: pseudo(proto, flat(P).length) }, ...P] : P);

    if (kind === 'wifi') {
      layer = '802.11';
      add('Frame control', toBytes(rest), '0x' + rest, 'Type, subtype and flags'); add('Duration', [0x3a, 0x01], '314 µs', 'Reserves the air for the reply');
      add('Receiver', dm, macStr(dm)); add('Transmitter', sm, macStr(sm)); add('BSSID', macOf('ap'), macStr(macOf('ap'))); add('Sequence control', be((hash(label) & 4095) << 4, 2));
    } else {
      layer = 'Ethernet';
      add('Destination MAC', dm, macStr(dm), dm[0] === 255 ? 'Broadcast' : dm[0] & 1 ? 'Multicast' : ''); add('Source MAC', sm, macStr(sm));
      if (o.vlan) { add('802.1Q tag', [0x81, 0], '0x8100', 'Marks a tagged frame'); add('Priority and VLAN', be(o.vlan, 2), 'VLAN ' + o.vlan, '3 bits priority, 1 bit drop hint, 12 bits VLAN ID'); }
      const et = kind === 'llc' ? hx(be(flat(P).length, 2)).slice(2) : kind === 'arp' ? '0806' : kind === 'eth' ? rest : v6 ? '86dd' : '0800';
      add(kind === 'llc' ? 'Length' : 'EtherType', toBytes(et), kind === 'llc' ? flat(P).length : '0x' + et, { '0806': 'ARP', '0800': 'IPv4', '86dd': 'IPv6', '888e': 'EAPOL', '8863': 'PPPoE discovery', '8864': 'PPPoE session', '8809': 'Slow protocols', '8847': 'MPLS unicast' }[et] || (kind === 'llc' ? 'A value up to 1500 is a length, not a type' : ''));
    }
    if (kind === 'arp') {
      layer = 'ARP'; add('Hardware type', [0, 1], 'Ethernet'); add('Protocol type', [8, 0], 'IPv4'); add('Address sizes', [6, 4], '6 and 4 bytes');
      add('Operation', [0, +rest], rest === '1' ? 'request' : 'reply'); add('Sender MAC', sm, macStr(sm)); add('Sender IP', ip4(src), src);
      add('Target MAC', rest === '1' ? Array(6).fill(0) : dm, rest === '1' ? 'unknown' : macStr(dm)); add('Target IP', ip4(o.ask || dst), o.ask || dst);
    } else if (proto && v6) {
      layer = 'IPv6'; const n = flat([...T, ...P]).length;
      add('Version, class, flow label', [0x60, 0, 0, 0], 'version 6'); add('Payload length', be(n, 2), n); add('Next header', [proto], proto === 58 ? 'ICMPv6' : proto); add('Hop limit', [o.ttl || 255], o.ttl || 255, '255 proves the sender is on this link');
      add('Source', ip6(src), src); add('Destination', ip6(dst), dst);
    } else if (proto) {
      layer = 'IPv4'; const n = flat([...T, ...P]).length + 20, ttl = o.ttl ?? (/^224\.|^239\./.test(dst) && kind === 'igmp' ? 1 : 64), id = be(hash(label + from) & 65535, 2);
      const h = [0x45, o.tos || 0, ...be(n, 2), ...id, 0x40, 0, ttl, proto, 0, 0, ...ip4(src), ...ip4(dst)], c = be(checksum(h), 2);
      add('Version and header length', [0x45], 'IPv4, 20 bytes'); add('DSCP and ECN', [o.tos || 0], { 0xc0: 'CS6, network control', 0xb8: 'EF, voice', 0x28: 'AF11, bulk data' }[o.tos] || 'best effort'); add('Total length', be(n, 2), n); add('Identification', id, hx(id));
      add('Flags and offset', [0x40, 0], "don't fragment"); add('TTL', [ttl], ttl, 'Drops by one at each router'); add('Protocol', [proto], { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 50: 'ESP', 89: 'OSPF', 112: 'VRRP' }[proto]); add('Header checksum', c, hx(c), 'Computed from this packet');
      add('Source', ip4(src), src); add('Destination', ip4(dst), dst);
    }
    F.push(...T, ...P);
    if (kind === 'llc') { layer = 'Ethernet'; const n = flat(F).length; if (n < 60) add('Padding', Array(60 - n).fill(0), 60 - n + ' bytes', 'Fills the frame to the Ethernet minimum'); }
    const [pr, info] = label.split('|'), raw = kind === 'arp' || kind === 'eth' || kind === 'llc' || kind === 'wifi';
    const out = { from, to, proto: pr, info, lost: !!o.lost, fields: F, size: flat(F).length, time,
      src: raw ? NODES[from][0] : src, dst: raw ? (dm[0] === 255 ? 'Broadcast' : NODES[to][0]) : dst };
    time += o.wait || (lan(src) && lan(dst) || raw ? .0006 : .0092);
    return out;
  }
}
const LESSONS = [];
if (typeof module !== 'undefined') Object.assign(globalThis, { NODES, PUBLIC_IP, LESSONS, dns, tls, hello, open3, bye, tlsUp, rtp, encodeLesson, checksum, be, hx, ascii, ip4, macOf, macStr, toBytes, hash });
