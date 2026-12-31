// node test.js: checks every lesson for shape, reachability and valid packets.
require('./packets.js'); for (const f of ['core', 'services', 'security', 'enterprise', 'paloalto-ngfw', 'prisma-sase']) require('./lessons/' + f + '.js');
require('./scripts.js'); require('./figures.js'); require('./ionfw.js'); require('./finder.js'); require('./sheet.js');
const assert = require('assert'); let packets = 0, bytes = 0;
const u16 = (b, i) => b[i] * 256 + b[i + 1];
assert.equal(new Set(LESSONS.map(l => l.id)).size, LESSONS.length, 'ids are unique');
for (const l of LESSONS) {
  const on = new Set(l.map.split(/[-,\s]+/));
  for (const k of on) assert(NODES[k], `${l.id}: unknown node ${k}`);
  assert(l.intro && l.ops.length === 3 && l.cli.length && l.wf && l.q[1].length === 3 && l.q[2], l.id + ' is incomplete');
  if (l.ref?.warn) assert(Array.isArray(l.ref.warn) && l.ref.warn.every(Boolean), l.id + ': bad warning');
  if (l.ref) for (const [h, rows] of l.ref.groups) assert(h && rows.every(r => r.length === 2 && r[0] && r[1]), l.id + ': bad reference ' + h);
  for (const s of l.st) assert(s[0] && s[1] && s[2], `${l.id}: bad step ${s[0]}`);
  for (const p of encodeLesson(l)) {
    const at = `${l.id} "${p.info}"`; packets++; bytes += p.size;
    assert(on.has(p.from) && on.has(p.to), at + ': node is not on the map');
    const b = p.fields.flatMap(f => f.bytes);
    assert(b.every(x => x === null || Number.isInteger(x) && x >= 0 && x < 256), at + ': bad byte');
    assert(b.length <= 1514, `${at}: ${b.length} bytes is over the Ethernet limit`);
    assert(p.fields.every(f => f.bytes.length), at + ': empty field ' + (p.fields.find(f => !f.bytes.length) || {}).name);
    const ip = p.fields.findIndex(f => f.layer === 'IPv4');
    if (ip >= 0) {
      const q = p.fields.slice(ip).flatMap(f => f.bytes);
      assert.equal(checksum(q.slice(0, 20)), 0, at + ': IP checksum'); assert.equal(u16(q, 2), q.length, at + ': IP length');
      const unused = q[9] === 17 && q[26] === 0 && q[27] === 0; assert(!unused || p.proto === 'VXLAN', at + ': zero UDP checksum');
      if (!unused && !q.includes(null) && (q[9] === 6 || q[9] === 17)) assert.equal(checksum([...q.slice(12, 20), 0, q[9], ...be(q.length - 20, 2), ...q.slice(20)]), 0, at + ': transport checksum');
    }
    if (p.proto === 'LACP') assert.equal(p.size, 124, at + ': LACPDU size');
    const inner = p.fields.filter(f => f.layer === 'Inner IPv4').flatMap(f => f.bytes);
    if (inner.length) assert.equal(checksum(inner), 0, at + ': inner IP checksum');
    const os = p.fields.filter(f => f.layer === 'OSPF').flatMap(f => f.bytes);
    if (os.length) { assert.equal(u16(os, 2), os.length, at + ': OSPF length'); assert.equal(checksum(os), 0, at + ': OSPF checksum');
      if (os[1] === 4) { let a = 0, c = 0; for (const x of os.slice(30)) { a = (a + x) % 255; c = (c + a) % 255; } assert(!a && !c, at + ': LSA checksum'); assert.equal(u16(os, 46), os.length - 28, at + ': LSA length'); } }
    if (p.fields.some(f => f.name === 'Marker')) { const m = p.fields.filter(f => f.layer === 'BGP').flatMap(f => f.bytes); assert.equal(u16(m, 16), m.length, at + ': BGP length'); }
    const rec = p.fields.findIndex(f => f.name === 'Record length');
    if (rec >= 0 && p.proto === 'TLS') { const n = u16(p.fields[rec].bytes, 0), next = p.fields.slice(rec + 1).findIndex(f => f.name === 'Content type'); assert.equal(p.fields.slice(rec + 1, next < 0 ? undefined : rec + 1 + next).reduce((s, f) => s + f.bytes.length, 0), n, at + ': TLS record length'); }
  }
}
// the zone picture: which rule decides each flow, by default and with rules switched
const by = (id, sw = {}) => ZONES.rules[ZONES.decide(ZONES.flows.find(f => f.id === id), Object.fromEntries(ZONES.rules.map(r => [r.id, sw[r.id] ?? r.on])))].id;
assert.deepEqual(ZONES.flows.map(f => by(f.id)), ['web-out', 'block-listed', 'interzone-default', 'publish-web', 'interzone-default', 'admin-ssh', 'interzone-default', 'intrazone-default', 'intrazone-default']);
assert.equal(by('bad', { 'block-listed': false }), 'web-out'); assert.equal(by('same', { 'deny-all': true }), 'deny-all'); assert.equal(by('web', { 'web-out': false }), 'interzone-default');
for (const l of LESSONS) if (l.fig) assert(FIGURES[l.fig], l.id + ': unknown figure');
// the ION firewall picture: where each path is cut, by default and with rules switched
{
  const R = Object.fromEntries(IONFW.rules.map(r => [r.id, r.on])), go = (id, sw = {}) => IONFW.run(IONFW.flows.find(f => f.id === id), { ...R, ...sw }), cuts = r => r.lanes.map(l => l.cut || 'out').join();
  // lanes: internet, fabric, Prisma Access, private WAN
  assert.equal(cuts(go('web')), 'fw,policy,out,policy'); assert.equal(cuts(go('meet')), 'out,policy,best,policy'); assert.equal(cuts(go('dc')), 'policy,out,policy,up');
  assert.equal(go('fail').way, null); assert.equal(go('fail', { 'web-direct': true }).way.id, 'internet'); assert.equal(go('guest').way.id, 'internet');
  assert.equal(cuts(go('gdc')), 'policy,fw,policy,fw'); assert.equal(go('in').way, null); assert.equal(go('adm').way.id, 'lan'); assert.equal(go('adm', { 'dc-admin': false }).way, null); assert.equal(go('next', { 'corp-tunnels': false }).way.id, 'cloud');
  for (const f of IONFW.flows) { const r = IONFW.run(f, R), t = IONFW.tell(f, r); for (const [id] of IONFW.stops) if (!IONFW.skip(f, id) && (r.way || IONFW.stops.findIndex(s => s[0] === id) <= 7)) assert(t[id][0] && t[id][1] && !/undefined|null/.test(t[id][1]), f.id + ': text for ' + id); }
}
// the ION fault finder: every branch leads to an end, nothing is orphaned, lessons and placeholders exist
{
  const N = FAULTS.nodes, reached = new Set(); let paths = 0;
  const walk = (id, path) => {
    const n = N[id]; assert(n, `fault finder: ${path.at(-1)} leads to unknown ${id}`); assert(!path.includes(id), 'fault finder: loop ' + [...path, id].join(' > ')); reached.add(id);
    assert(n.t && n.d, id + ': text missing'); for (const c of n.cmd || []) assert(!/[{}]/.test(FINDER.fill(c)) && (c.match(/"/g) || []).length % 2 === 0, `${id}: bad command ${c}`);
    if (n.who) { paths++; assert(!n.a && LESSONS.some(l => l.id === n.see), id + ': bad end'); return; }
    assert(n.cmd?.length && n.a?.length > 1, id + ': needs a command and two answers'); for (const [t, to] of n.a) { assert(t); walk(to, [...path, id]); }
  };
  for (const [id, t, s, first] of FAULTS.symptoms) { assert(id && t && s); walk(first, ['symptom ' + id]); }
  for (const id in N) assert(reached.has(id), 'fault finder: nothing leads to ' + id);
  console.log(`fault finder: ${FAULTS.symptoms.length} symptoms, ${Object.values(N).filter(n => !n.who).length} checks, ${Object.values(N).filter(n => n.who).length} causes, ${paths} paths: all valid`);
}
// the command sheet: every command is also explained in a lesson or used by the fault finder, whatever the example address
{
  const plain = c => c.replace(/\d+(\.\d+){3}/g, 'IP').replace(/\s+#.*/, ''), known = new Set([...LESSONS.flatMap(l => [...l.cli, ...(l.ref?.groups || []).flatMap(g => g[1].map(r => r[0]))]), ...Object.values(FAULTS.nodes).flatMap(n => (n.cmd || []).map(c => FINDER.fill(c)))].map(plain));
  let n = 0; for (const [h, rows] of SHEET.groups) for (const [c, w] of rows) { n++; assert(h && w && !/[{}]/.test(FINDER.fill(c)), 'command sheet: ' + c); assert(known.has(plain(FINDER.fill(c))), 'command sheet: not explained anywhere: ' + c); }
  assert(SHEET.text().includes('dump overview')); console.log(`command sheet: ${n} commands, all explained elsewhere`);
}
for (const l of LESSONS) for (const [t, u] of l.doc || []) assert(t && /^https:\/\/[^\s]+$/.test(u) && !/undefined/.test(u), l.id + ': bad link ' + u);
for (const f in SCRIPTS) assert.equal(SCRIPTS[f], require('fs').readFileSync(__dirname + '/tools/' + f, 'utf8'), f + ': scripts.js and tools/ differ');
for (const l of LESSONS) if (l.code) assert(SCRIPTS[l.code.file] && l.code.title && l.code.note && l.code.steps.every(Boolean) && l.code.info.every(([h, r]) => h && r.every(x => x.length === 2 && x[0] && x[1])) && l.code.use.every(u => u.length === 2 && u[0].includes(l.code.file)), l.id + ': bad script');
console.log(`${LESSONS.length} lessons, ${LESSONS.reduce((s, l) => s + l.st.length, 0)} steps, ${packets} packets, ${bytes} bytes: all valid`);
