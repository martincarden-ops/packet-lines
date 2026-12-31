// ionfw.js: the picture "ION firewall, ingress to egress". IONFW is the logic without DOM, so Node can test it.
// Order of the stations: Palo Alto, "Flow Sequence in a Prisma SD-WAN Branch Site". NAT after path selection: "NAT Topologies Use Cases".
const IONFW = {
  lanes: { internet: ['Internet', 'internet'], vpn: ['Fabric VPN', 'vpn'], cloud: ['Prisma Access', 'cloud'], priv: ['Private WAN', 'private'], lan: ['Office LAN', 'corp'] },
  rules: [
    { id: 'guest-web', from: ['guest'], to: ['internet'], apps: ['web'], what: 'Guests may open websites', on: true },
    { id: 'corp-tunnels', from: ['corp'], to: ['vpn', 'cloud', 'private'], what: 'Staff may use every company path', on: true },
    { id: 'meeting-direct', from: ['corp'], to: ['internet'], apps: ['video-meeting'], what: 'Only video meetings may go direct', on: true },
    { id: 'web-direct', from: ['corp'], to: ['internet'], apps: ['web'], what: 'Staff may open websites direct', on: false },
    { id: 'dc-admin', from: ['vpn'], to: ['corp'], apps: ['ssh'], what: 'Admins come in from the data centre', on: true },
    { id: 'default', what: 'No rule matched', deny: true, on: true }],
  // policy: paths that path policy allows, best one first. down: paths that are not working
  flows: [
    { id: 'web', n: 'Laptop opens a website', zone: 'corp', port: 'LAN port', app: 'web', policy: ['cloud', 'internet'], down: [] },
    { id: 'meet', n: 'Laptop joins a video meeting', zone: 'corp', port: 'LAN port', app: 'video-meeting', policy: ['internet', 'cloud'], down: [] },
    { id: 'dc', n: 'Laptop opens a data centre app', zone: 'corp', port: 'LAN port', app: 'dc-app', policy: ['priv', 'vpn'], down: ['priv'] },
    { id: 'fail', n: 'Same website, Prisma Access is down', zone: 'corp', port: 'LAN port', app: 'web', policy: ['cloud', 'internet'], down: ['cloud'], why: 'Path policy had a backup, but a backup path needs a security rule too. Switch web-direct on and send it again.' },
    { id: 'guest', n: 'Guest opens a website', zone: 'guest', port: 'Guest port', app: 'web', policy: ['internet'], down: [] },
    { id: 'gdc', n: 'Guest tries a data centre app', zone: 'guest', port: 'Guest port', app: 'dc-app', policy: ['priv', 'vpn'], down: [], why: 'Path policy only asks which way is good. It would have sent the guest to the data centre. The firewall is what stops it.' },
    { id: 'in', n: 'Outsider knocks from the internet', zone: 'internet', port: 'WAN port', app: 'ssh', lanes: ['lan'], policy: ['lan'], down: [] },
    { id: 'adm', n: 'Admin comes in through the fabric', zone: 'vpn', port: 'WAN port, tunnel', app: 'ssh', lanes: ['lan'], policy: ['lan'], down: [], sealed: true },
    { id: 'next', n: 'Next packet of a known flow', zone: 'corp', port: 'LAN port', app: 'web', policy: ['cloud'], lanes: ['cloud'], down: [], known: true }],
  stops: [['in', 'Port in', 0], ['read', 'Decrypt, read', 0], ['flow', 'Known flow?', 0], ['app', 'Name the app', 0], ['qos', 'QoS class', 0], ['up', 'Path up?', 1], ['policy', 'Path policy', 1], ['fw', 'Firewall', 1], ['best', 'Best path', 1], ['nat', 'NAT', 2], ['queue', 'Queue', 2], ['enc', 'Encrypt', 2], ['out', 'Port out', 2]],
  rule(f, zone, on) { return this.rules.find(r => (on ? on[r.id] : r.on) && (r.deny || r.from.includes(f.zone) && r.to.includes(zone) && (!r.apps || r.apps.includes(f.app)))); },
  run(f, on) { // each lane: where it is cut (null = the way out), and the rule that judged it
    const lanes = (f.lanes || ['internet', 'vpn', 'cloud', 'priv']).map(id => { const [name, zone] = this.lanes[id], l = { id, name, zone, cut: null, rule: null };
      if (f.known) return l; if (f.down.includes(id)) l.cut = 'up'; else if (!f.policy.includes(id)) l.cut = 'policy'; else { l.rule = this.rule(f, zone, on); if (l.rule.deny) l.cut = 'fw'; } return l; });
    const way = f.policy.map(id => lanes.find(l => l.id === id)).find(l => l && !l.cut) || null;
    for (const l of lanes) if (!l.cut && l !== way) l.cut = 'best';
    return { lanes, way };
  },
  skip(f, id) { return !!f.known && ['app', 'qos', 'up', 'policy', 'fw'].includes(id); },
  tell(f, r) {
    const list = a => a.map(l => l.name).join(' and '), cut = k => r.lanes.filter(l => l.cut === k), w = r.way, tunnel = w && ['vpn', 'cloud'].includes(w.id), inward = !!f.lanes && !f.known, judged = r.lanes.filter(l => l.rule), ok = judged.filter(l => !l.rule.deny), no = judged.filter(l => l.rule.deny);
    return {
      in: ['The packet arrives', `It enters by the ${f.port}. That gives it its source zone: ${f.zone}. A port or network can belong to one zone only.`],
      read: ['Decrypt and read it', `${f.sealed ? 'It came through a tunnel, so the ION decrypts it first.' : 'It is not in a tunnel, so there is nothing to decrypt.'} Then the ION reads addresses, protocol and ports, and checks that it can reach the destination.`],
      flow: ['Is this a known flow?', f.known ? 'Yes, and it uses the same path as before. It goes straight to the last path checks. No firewall rule is read again.' : 'No, so it goes through every check. Later packets take a short cut.'],
      app: ['Which application is it?', `The ION names it: ${f.app}. The very first packet often does not say enough, so it starts as a default application and gets its real name a few packets later.`],
      qos: ['Which QoS class?', 'The application decides how urgent the packet is. The class is only noted here. It is used at the end, in the queue.'],
      up: ['Which paths work?', cut('up').length ? `${list(cut('up'))} is down and drops out.` : inward ? 'The destination is on the LAN side, and it can be reached.' : 'All paths are up, so all stay in the race.'],
      policy: ['Which paths suit this application?', cut('policy').length ? `Path policy does not use ${list(cut('policy'))} for ${f.app}. This is about good routes, not about safety.` : inward ? 'There is only one way to the office network.' : 'Path policy allows every path that is left.'],
      fw: ['The firewall checks each path that is left', `${[ok.length && `${ok.map(l => `From ${f.zone} to ${l.zone}: allowed by ${l.rule.id}`).join('. ')}.`, no.length && `${no.map(l => `From ${f.zone} to ${l.zone}: no rule, so denied`).join('. ')}.`].filter(Boolean).join(' ')}${w ? '' : ' No path is left, so the packet ends here.'}`],
      best: ['Choose the best path', f.known ? 'The ION checks that the path still performs well, and stays on it.' : w ? `${cut('best').length ? `${list(cut('best'))} was allowed as well, but ${w.name} is the better choice now.` : `Only ${w.name} is left.`} Health probes, link quality and free bandwidth decide here.` : ''],
      nat: ['Change the address?', w?.id === 'internet' ? 'Yes. Traffic that goes straight to the internet gets the address of the WAN port. This is the default.' : 'No. By default, the ION only translates traffic that goes straight to the internet.'],
      queue: ['Wait your turn', inward ? 'This traffic goes to the LAN. The queue is for traffic from LAN to WAN.' : 'Now the QoS class counts. Urgent packets leave first. A packet that is too large for the path is split here.'],
      enc: ['Encrypt it?', tunnel ? `Yes. ${w.name} is a tunnel, so the packet is encrypted. The network outside sees only the tunnel.` : 'No. This way out is not a tunnel.'],
      out: ['The packet leaves', w ? `It leaves by ${w.name}, in zone ${w.zone}. Replies belong to the same flow. If a reply comes back on a different path, the firewall checks it again.` : '']
    };
  }
};

if (typeof FIGURES !== 'undefined') FIGURES.ionfw = box => {
  const on = Object.fromEntries(IONFW.rules.map(r => [r.id, r.on])), calm = matchMedia('(prefers-reduced-motion: reduce)'), S = IONFW.stops, ids = S.map(s => s[0]), esc = s => String(s).replace(/[&<>"]/g, c => `&#${c.charCodeAt(0)};`);
  let flow = IONFW.flows[0], res, walk, at, narrow, frame = 0, playing = false;
  const WIDE = { w: 780, h: 672, r1: 74, x1: [62, 222, 381, 541, 700], L: 26, R: 756, t1: 172, fan: [72, 130], lanes: [268, 330, 392, 454], name: 136, gate: { up: 316, policy: 418, fw: 540, best: 656 }, end: 700, wall: 46, t2: 554, r3: 602, x3: [110, 300, 490, 680], fs: 14 };
  const TALL = { w: 350, h: 672, r1: 74, x1: [36, 104, 172, 240, 306], L: 9, R: 341, t1: 172, fan: [16, 34], lanes: [268, 330, 392, 454], name: 38, gate: { up: 142, policy: 188, fw: 237, best: 285 }, end: 322, wall: 28, t2: 554, r3: 602, x3: [48, 133, 218, 303], fs: 12 };
  box.innerHTML = `<h3>One packet, from port to port</h3><p class="small">Choose a packet and send it. The lines in the middle are all the ways out. Watch where each one is cut.</p>
    <div id="iflows" role="group" aria-label="Packet to send">${IONFW.flows.map(f => `<button data-f="${f.id}">${f.n}</button>`).join('')}</div>
    <div id="ifw"></div><div id="itell" role="status"></div>
    <div id="ictl"><button data-go="play">Send packet</button><button data-go="back">Back</button><button data-go="next">Next</button><button data-go="all">Show result</button></div>
    <h3>The firewall rules, read from the top</h3><p class="small">Example rules. Switch one on or off and see which path opens or closes.</p><ul id="irules">${IONFW.rules.map(r => `<li data-r="${r.id}"><label><input type="checkbox" data-rule="${r.id}"${r.on ? ' checked' : ''}${r.deny ? ' disabled' : ''}><b>${r.id}</b></label><span>${r.deny ? 'any zone to any other zone' : `${r.from.join(', ')} to ${r.to.join(', ')}${r.apps ? ', ' + r.apps.join(', ') : ', any app'}`}</span><em class="${r.deny ? 'no' : 'ok'}">${r.deny ? 'deny' : 'allow'}</em><small>${r.what}</small></li>`).join('')}</ul>`;
  const q = s => box.querySelector(s);
  const words = (t, x, y, G) => { const p = t.split(narrow ? ' ' : '|'); return p.map((w, i) => `<text x="${x}" y="${y + i * 15}" text-anchor="middle">${w}</text>`).join(''); };
  const calc = () => { res = IONFW.run(flow, on); walk = ids.filter(id => !IONFW.skip(flow, id) && (res.way || ids.indexOf(id) <= ids.indexOf('fw'))); };
  function show() {
    narrow = box.clientWidth < 620; const G = narrow ? TALL : WIDE, tell = IONFW.tell(flow, res), now = walk[at], ni = ids.indexOf(now), last = at === walk.length - 1, one = res.lanes.length === 1, ys = one ? [361] : G.lanes, mid = 361;
    // the lane that the packet follows; a blocked packet follows the first lane that reaches the wall
    const hero = res.way || res.lanes.find(l => l.cut === 'fw'), hy = ys[res.lanes.indexOf(hero)], cutX = l => l.cut ? G.gate[l.cut] : G.end, past = id => ids.indexOf(id) <= ni;
    const pos = { ...Object.fromEntries(['in', 'read', 'flow', 'app', 'qos'].map((k, i) => [k, [G.x1[i], G.r1]])), ...Object.fromEntries(['up', 'policy', 'fw', 'best'].map(k => [k, [G.gate[k], hy]])), ...Object.fromEntries(['nat', 'queue', 'enc', 'out'].map((k, i) => [k, [G.x3[i], G.r3]])) };
    const j = narrow ? 8 : 15, down1 = [[G.R, G.r1 + 14], [G.R, G.t1 - j], [G.R - j, G.t1], [G.L + j, G.t1], [G.L, G.t1 + j], [G.L, mid - j], [G.fan[0], mid]], fan = [G.fan[1], hy], down2 = [[G.end, hy], [G.R, hy + (narrow ? 19 : 30)], [G.R, G.t2 - j], [G.R - j, G.t2], [G.L + j, G.t2], [G.L, G.t2 + j], [G.L, G.r3 - j], [G.x3[0] - 20, G.r3]];
    // full route with the index of each station in it
    const pts = [], mark = {}; for (const id of ids) { if (id === 'up') pts.push(...down1, fan); if (id === 'nat') pts.push(...down2); mark[id] = pts.length; pts.push(pos[id]); if (!res.way && id === 'fw') break; }
    const line = p => 'M' + p.map(a => a.join(' ')).join(' L'), bad = !res.way;
    const cls = id => IONFW.skip(flow, id) ? 'skip' : ids.indexOf(id) > ni || !walk.includes(id) ? 'later' : id === now ? 'now' : 'past';
    const stop = (id, name) => { const [x, y] = pos[id]; return `<g class="st ${cls(id)}" data-st="${id}"><rect x="${x - (narrow ? 34 : 60)}" y="${y - 22}" width="${narrow ? 68 : 120}" height="70" fill="transparent"/><circle cx="${x}" cy="${y}" r="13"/>${words(name, x, y + 34, G)}</g>`; };
    const X = (x, y) => `<path class="cutx" d="M${x - 8} ${y - 8}l16 16M${x + 8} ${y - 8}l-16 16"/>`;
    const wall = () => { const x = G.gate.fw - G.wall / 2, y0 = 232, h = 250, bw = G.wall / 2; let s = `<rect class="mortar" x="${x}" y="${y0}" width="${G.wall}" height="${h}"/>`;
      for (let r = 0; r < h / 12.5; r++) for (let c = 0; c < 3; c++) { const l = Math.max(x, x + (c - (r % 2) / 2) * bw), e = Math.min(x + G.wall, x + (c + 1 - (r % 2) / 2) * bw); if (e > l) s += `<rect class="brick" x="${l + 1}" y="${y0 + r * 12.5 + 1}" width="${e - l - 2}" height="10.5"/>`; }
      return s + res.lanes.map((l, i) => l.rule && !l.rule.deny && past('fw') || flow.known ? `<rect class="door" x="${x - 1}" y="${ys[i] - 15}" width="${G.wall + 2}" height="30"/>` : '').join(''); };
    const gate = (k, n) => k === 'fw' ? '' : `<line class="gate ${cls(k)}" x1="${G.gate[k]}" x2="${G.gate[k]}" y1="237" y2="477"/>`;
    q('#ifw').innerHTML = `<svg viewBox="0 0 ${G.w} ${G.h}" style="font-size:${G.fs}px" role="img" aria-label="${esc(`${flow.n}. ${res.way ? 'Leaves by ' + res.way.name : 'Stopped at the firewall'}`)}">
      ${[[14, 142, narrow ? '1  Who are you?' : '1  Coming in: who are you?'], [190, 338, ''], [566, 98, '']].map(([y, h, t], i) => `<rect class="band b${i}" x="0" y="${y}" width="${G.w}" height="${h}"/>${t ? `<text class="bt" x="${narrow ? 12 : 16}" y="${y + 22}">${t}</text>` : ''}`).join('')}<text class="bt" x="${narrow ? 24 : 44}" y="213">2  Which way, and may you use it?</text><text class="bt" x="${narrow ? 24 : 44}" y="${G.t2 - 9}">3  Going out: get ready</text>
      <path class="base" d="${line([pos.in, pos.qos, ...down1])}"/><path class="base" d="${line([...down2.slice(1), pos.out])}"/>
      ${res.lanes.map((l, i) => `<path class="base" d="${line([[G.fan[0], mid], [G.fan[1], ys[i]], [G.end, ys[i]]])}"/>`).join('')}
      ${ni >= 5 || flow.known ? res.lanes.map((l, i) => { const x = cutX(l), seen = l.cut ? past(l.cut) : false, gx = seen ? x : Math.max(G.gate.up, Math.min(ni > 8 ? G.end : G.gate[now] ?? G.end, G.end)); return `<path class="lane z-${l.zone}${seen ? ' dead' : ''}" d="${line([[G.fan[0], mid], [G.fan[1], ys[i]], [flow.known && ni < 5 ? G.fan[1] : gx, ys[i]]])}"/>`; }).join('') : ''}
      <path class="done${bad ? ' bad' : ''}" d="${line(pts.slice(0, mark[now] + 1))}"/>
      ${['up', 'policy', 'best'].map(gate).join('')}<g class="wall ${cls('fw')}" data-st="fw">${wall()}</g>
      ${res.lanes.map((l, i) => l === res.way && past('fw') || flow.known ? `<path class="thru" d="M${G.gate.fw - G.wall / 2 - 2} ${ys[i]}H${G.gate.fw + G.wall / 2 + 2}"/>` : l.cut === 'best' && past('fw') ? `<path class="lane z-${l.zone}" d="M${G.gate.fw - G.wall / 2 - 2} ${ys[i]}H${past('best') ? G.gate.best : G.gate.fw + G.wall / 2 + 2}"/>` : '').join('')}
      ${res.lanes.map((l, i) => l.cut && past(l.cut) ? `<g class="cut ${l.cut === 'fw' ? 'no' : ''}"><circle cx="${cutX(l)}" cy="${ys[i]}" r="14"/>${X(cutX(l), ys[i])}</g>` : '').join('')}
      ${res.lanes.map((l, i) => `<g class="z-${l.zone}"><text class="ln" x="${G.name}" y="${ys[i] - 11}">${l.name}</text><text class="lz" x="${G.name}" y="${ys[i] + 21}">zone ${l.zone}</text><circle class="lend" cx="${G.end}" cy="${ys[i]}" r="9"/></g>`).join('')}
      ${['up', 'policy', 'fw', 'best'].map(k => `<g class="st gt ${cls(k)}" data-st="${k}"><rect x="${G.gate[k] - 24}" y="232" width="48" height="285" fill="transparent"/>${words(S.find(s => s[0] === k)[1].replace(narrow ? /^Path / : /$^/, '').replace(/^\w/, c => c.toUpperCase()), G.gate[k], 502, G)}</g>`).join('')}
      ${S.filter(s => s[2] !== 1).map(s => stop(s[0], s[1])).join('')}
      <g class="z-${flow.zone}"><rect class="zp" x="${G.x1[0] - (narrow ? 32 : 46)}" y="${G.r1 + (narrow ? 55 : 50)}" width="${narrow ? 72 : 112}" height="22" rx="11"/><text class="zt" x="${G.x1[0] + (narrow ? 4 : 10)}" y="${G.r1 + (narrow ? 70 : 65)}" text-anchor="middle">${narrow ? '' : 'zone '}${flow.zone}</text></g>
      ${bad && last ? `<text class="stopt" x="${G.end + (narrow ? 22 : 50)}" y="${narrow ? 236 : 246}" text-anchor="end">Stopped</text>` : ''}
      <g class="pk ${last ? bad ? 'no' : 'ok' : ''}"><circle r="${narrow ? 14 : 17}"/><path d="${last ? bad ? 'M-6-6l12 12M6-6l-12 12' : 'M-7 0l5 5 9-11' : 'M-8-5h16v10h-16zl8 6 8-6'}"/></g></svg>`;
    const m = q('.pk'), P = pos[now]; m.setAttribute('transform', `translate(${P[0]} ${P[1]})`); show.path = { pts, mark, m };
    const [t, d] = tell[now], sum = last ? bad ? 'Blocked at the firewall' : `Leaves by ${res.way.name}` : null;
    q('#itell').className = last ? bad ? 'no' : 'ok' : ''; q('#itell').innerHTML = `<p class="small">${last ? 'Result' : `Step ${at + 1} of ${walk.length}`}</p><strong>${esc(sum || t)}</strong><p>${esc(d)}${last && bad && flow.why ? ' ' + esc(flow.why) : ''}</p>`;
    box.querySelectorAll('[data-f]').forEach(b => b.setAttribute('aria-pressed', b.dataset.f === flow.id));
    q('[data-go=back]').disabled = at === 0; q('[data-go=next]').disabled = last; q('[data-go=play]').textContent = playing ? 'Pause' : 'Send packet';
    const used = new Set(past('fw') ? res.lanes.map(l => l.rule?.id).filter(Boolean) : []); box.querySelectorAll('[data-r]').forEach(li => { li.className = `${used.has(li.dataset.r) ? 'hit' : ''}${on[li.dataset.r] ? '' : ' off'}`; });
  }
  // glide along the route to station n, then draw it
  function step(n, then) {
    cancelAnimationFrame(frame); n = Math.max(0, Math.min(walk.length - 1, n)); if (calm.matches || n !== at + 1) { at = n; show(); then?.(); return; }
    const { pts, mark, m } = show.path, seg = pts.slice(mark[walk[at]], mark[walk[n]] + 1), len = seg.slice(1).map((p, i) => Math.hypot(p[0] - seg[i][0], p[1] - seg[i][1])), sum = len.reduce((a, b) => a + b, 0) || 1, ms = Math.min(1100, 260 + sum * 1.1), t0 = performance.now();
    at = n; const move = t => { if (!m.isConnected) return; let d = sum * Math.min(1, Math.max(0, t - t0) / ms), i = 0; while (i < len.length - 1 && d > len[i]) d -= len[i++]; const a = seg[i], b = seg[i + 1] || a, f = len[i] ? Math.min(1, d / len[i]) : 1; m.setAttribute('transform', `translate(${a[0] + (b[0] - a[0]) * f} ${a[1] + (b[1] - a[1]) * f})`); if (t - t0 < ms) frame = requestAnimationFrame(move); else { show(); then?.(); } }; frame = requestAnimationFrame(move);
  }
  let timer = 0; const halt = () => { playing = false; clearTimeout(timer); };
  const run = () => { if (!playing || !box.isConnected || !q('#ifw')) return; if (at >= walk.length - 1) { playing = false; show(); return; } step(at + 1, () => { timer = setTimeout(run, at === ids.indexOf('fw') ? 1500 : 750); }); };
  const all = () => { at = walk.length - 1; show(); };
  box.onclick = e => {
    const b = e.target.closest('[data-f],[data-go],[data-st]'); if (!b) return; const { f, go, st } = b.dataset;
    if (go === 'play' && playing) { halt(); show(); return; } halt(); cancelAnimationFrame(frame);
    if (f) { flow = IONFW.flows.find(x => x.id === f); calc(); at = 0; }
    if (f || go === 'play') { if (at >= walk.length - 1) at = 0; if (calm.matches && f) return all(); playing = true; show(); timer = setTimeout(run, 500); }
    else if (go === 'back') step(at - 1); else if (go === 'next') step(at + 1); else if (go === 'all') all(); else if (walk.includes(st)) { at = walk.indexOf(st); show(); }
  };
  box.onchange = e => { const r = e.target.dataset.rule; if (!r) return; halt(); cancelAnimationFrame(frame); on[r] = e.target.checked; calc(); all(); };
  FIGURES.resize = () => { if ((box.clientWidth < 620) !== narrow) { halt(); show(); } };
  calc(); all();
};
if (typeof globalThis !== 'undefined') Object.assign(globalThis, { IONFW });
