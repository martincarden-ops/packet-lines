// figures.js: interactive pictures for lessons that set `fig`. ZONES holds the rule logic without DOM, so Node can test it.
const ZONES = {
  rules: [
    { id: 'block-listed', from: 'trust', to: 'untrust', what: 'Any app, to addresses on a block list', act: 'deny', on: true, hit: f => f.listed },
    { id: 'web-out', from: 'trust', to: 'untrust', what: 'web-browsing, ssl, dns on their normal ports', act: 'allow', on: true, hit: f => ['ssl', 'web-browsing', 'dns'].includes(f.app) },
    { id: 'publish-web', from: 'untrust', to: 'dmz', what: 'ssl to the published address', act: 'allow', on: true, hit: f => f.app === 'ssl' },
    { id: 'admin-ssh', from: 'trust', to: 'dmz', what: 'ssh, from the laptop only', act: 'allow', on: true, hit: f => f.app === 'ssh' && f.a === 'pc' },
    { id: 'deny-all', from: 'any', to: 'any', what: 'Everything that is left', act: 'deny', on: false, hit: () => true },
    { id: 'intrazone-default', from: 'any', to: 'same zone', what: 'Built in', act: 'allow', on: true, fixed: true, hit: f => f.from === f.to },
    { id: 'interzone-default', from: 'any', to: 'another zone', what: 'Built in', act: 'deny', on: true, fixed: true, hit: f => f.from !== f.to }],
  flows: [
    { id: 'web', n: 'Laptop opens a website', a: 'pc', b: 'web', from: 'trust', to: 'untrust', app: 'ssl' },
    { id: 'bad', n: 'Laptop calls a listed address', a: 'pc', b: 'bad', from: 'trust', to: 'untrust', app: 'ssl', listed: true, why: { 'block-listed': 'The block rule sits above the allow rule, so it wins. This is how you distrust one destination without closing the internet.', 'web-out': 'With the block rule off, a harmful address looks like any other website. The zone alone cannot tell them apart.' } },
    { id: 'hide', n: 'Laptop hides SSH on port 443', a: 'pc', b: 'out', from: 'trust', to: 'untrust', app: 'ssh', why: { 'interzone-default': 'The port looks right but the application is wrong. The handshake can pass first, because App-ID needs to see data before it can name the application.' } },
    { id: 'pub', n: 'Customer opens our public site', a: 'out', b: 'dmz', from: 'untrust', to: 'dmz', app: 'ssl', why: { 'publish-web': 'Destination NAT sends the public address to the DMZ server. The rule uses the public address, but the zone where the server really lives.' } },
    { id: 'scan', n: 'Outsider tries SSH to the DMZ', a: 'out', b: 'dmz', from: 'untrust', to: 'dmz', app: 'ssh' },
    { id: 'adm', n: 'Laptop manages the DMZ server', a: 'pc', b: 'dmz', from: 'trust', to: 'dmz', app: 'ssh', why: { 'admin-ssh': 'Trust needs a rule to reach the DMZ too. This one names a single source and a single application.' } },
    { id: 'lat', n: 'Hacked DMZ server attacks the laptop', a: 'dmz', b: 'pc', from: 'dmz', to: 'trust', app: 'smb', why: { 'interzone-default': 'This is why the DMZ exists. An attacker who takes the public server still has no path inside.' } },
    { id: 'same', n: 'Laptop reaches the app server', a: 'pc', b: 'app', from: 'trust', to: 'trust', app: 'ssl', why: { 'intrazone-default': 'Two interfaces, one zone, so it passes with no rule of yours, no threat inspection and no log unless you change the default rule. Malware spreads this way.', 'deny-all': 'A broad deny above the defaults also stops traffic inside a zone. This often surprises people after a rule clean-up.' } },
    { id: 'self', n: 'Outsider pings the firewall', a: 'out', b: 'fw', from: 'untrust', to: 'untrust', app: 'ping', why: { 'intrazone-default': 'The outside interface is itself in untrust, so this is same-zone traffic and policy allows it. The firewall still answers only if the interface management profile permits ping.' } }],
  // first match from the top wins, exactly as in a real rulebase
  decide(flow, on) { return this.rules.findIndex(r => (on ? on[r.id] : r.on) && (r.from === 'any' || r.from === flow.from) && (['any', 'same zone', 'another zone'].includes(r.to) || r.to === flow.to) && r.hit(flow)); }
};

const FIGURES = {
  zones(box) {
    const on = Object.fromEntries(ZONES.rules.map(r => [r.id, r.on])), calm = matchMedia('(prefers-reduced-motion: reduce)');
    let flow = ZONES.flows[0], frame = 0, narrow;
    const names = { pc: 'Laptop', app: 'App server', web: 'Website', out: 'Outside client', bad: 'Listed address', dmz: 'DMZ server' };
    const WIDE = { w: 780, h: 420, zones: { trust: [8, 20, 225, 270], untrust: [547, 20, 225, 380], dmz: [275, 290, 232, 110] }, fw: [300, 85, 180, 110], at: { pc: [115, 95], app: [115, 210], web: [665, 95], out: [665, 205], bad: [665, 315], dmz: [391, 345] },
      port: { pc: [300, 115], app: [300, 165], untrust: [480, 140], dmz: [391, 195] }, label: { pc: [306, 107, 'start', '1/2'], app: [306, 184, 'start', '1/4'], untrust: [474, 127, 'end', '1/1'], dmz: [397, 184, 'start', '1/3'] }, name: [390, 74] };
    const TALL = { w: 350, h: 480, zones: { untrust: [3, 6, 344, 128], trust: [3, 345, 218, 128], dmz: [229, 345, 118, 128] }, fw: [60, 195, 230, 90], at: { web: [58, 68], out: [175, 68], bad: [290, 68], pc: [58, 405], app: [162, 405], dmz: [288, 405] },
      port: { untrust: [175, 195], pc: [90, 285], app: [162, 285], dmz: [262, 285] }, label: { untrust: [179, 215, 'start', '1/1'], pc: [94, 306, 'start', '1/2'], app: [166, 306, 'start', '1/4'], dmz: [258, 306, 'end', '1/3'] }, name: [70, 185, 'start'] };
    box.innerHTML = `<h3>Try it: who does the firewall trust?</h3><p class="small">Choose some traffic and see which rule decides. Then switch rules off or on and send it again.</p>
      <div id="flows" role="group" aria-label="Traffic to send">${ZONES.flows.map(f => `<button data-flow="${f.id}">${f.n}</button>`).join('')}</div><div id="zmap"></div><div id="verdict" role="status"></div>
      <div class="scroll"><table id="rules"><thead><tr><th>On</th><th>Rule, read from the top</th><th>Action</th><th>From and to</th><th>Matches</th></tr></thead><tbody></tbody></table></div>`;
    const q = s => box.querySelector(s);
    const show = animate => {
      cancelAnimationFrame(frame); narrow = box.clientWidth < 620; const G = narrow ? TALL : WIDE, n = ZONES.decide(flow, on), rule = ZONES.rules[n], ok = rule.act === 'allow';
      const portOf = k => G.port[k] || G.port.untrust, mid = [G.fw[0] + G.fw[2] / 2, G.fw[1] + G.fw[3] / 2];
      const pts = [G.at[flow.a], portOf(flow.a), mid, ...(ok && flow.b !== 'fw' ? [portOf(flow.b), G.at[flow.b]] : [])], d = 'M' + pts.map(p => p.join(' ')).join(' L');
      box.querySelectorAll('[data-flow]').forEach(b => b.setAttribute('aria-pressed', b.dataset.flow === flow.id));
      q('#zmap').innerHTML = `<svg viewBox="0 0 ${G.w} ${G.h}" role="img" aria-label="${flow.n}: ${ok ? 'allowed' : 'blocked'} by rule ${rule.id}">
        ${Object.entries(G.zones).map(([z, [x, y, w, h]]) => `<g class="z-${z}"><rect class="zone" x="${x}" y="${y}" width="${w}" height="${h}" rx="10"/><text class="zname" x="${x + 12}" y="${y + 23}">${z}</text></g>`).join('')}
        <rect class="box" x="${G.fw[0]}" y="${G.fw[1]}" width="${G.fw[2]}" height="${G.fw[3]}" rx="8"/><text class="fwname" x="${G.name[0]}" y="${G.name[1]}" text-anchor="${G.name[2] || 'middle'}">NGFW</text>
        <path class="way ${ok ? 'ok' : 'no'}" d="${d}"/>
        ${Object.entries(G.port).map(([k, [x, y]]) => `<g class="z-${k === 'untrust' || k === 'dmz' ? k : 'trust'}"><rect class="port" x="${x - 7}" y="${y - 7}" width="14" height="14" rx="2"/></g>`).join('')}
        ${Object.values(G.label).map(([x, y, a, t]) => `<text class="plabel" x="${x + (a === 'start' ? 6 : a === 'end' ? -6 : 0)}" y="${y}" text-anchor="${a}">${t}</text>`).join('')}
        ${Object.entries(G.at).map(([k, [x, y]]) => `<circle class="stop${k === flow.a || k === flow.b ? ' on' : ''}" cx="${x}" cy="${y}" r="11"/><text x="${x}" y="${y + 30}" text-anchor="middle">${narrow ? names[k].replace('Outside client', 'Outsider').replace('Listed address', 'Listed') : names[k]}</text>`).join('')}
        <g class="mover ${ok ? 'ok' : 'no'}"><circle r="15"/><path d="${ok ? 'M-6 0l4 5 8-10' : 'M-5-5l10 10M5-5l-10 10'}"/></g></svg>`;
      const line = q('.way'), m = q('.mover'), len = line.getTotalLength(), put = f => { const p = line.getPointAtLength(len * f); m.setAttribute('transform', `translate(${p.x} ${p.y})`); };
      put(1);
      if (animate && !calm.matches) { const t0 = performance.now(), move = t => { if (!m.isConnected) return; const f = Math.min(1, Math.max(0, t - t0) / 1100); put(f); if (f < 1) frame = requestAnimationFrame(move); }; put(0); frame = requestAnimationFrame(move); }
      const plain = rule.fixed ? (ok ? 'Both ends are in the same zone, and no rule above matched.' : `No rule allows ${flow.app} from ${flow.from} to ${flow.to}, so the built-in rule between zones blocks it.`) : `This is the first rule from the top that matches ${flow.app} from ${flow.from} to ${flow.to}.${ok ? ' Replies belong to the same session and need no rule of their own.' : ''}`;
      q('#verdict').className = ok ? 'ok' : 'no';
      q('#verdict').innerHTML = `<strong>${ok ? 'Allowed' : 'Blocked'} by ${rule.id}</strong><p>${flow.from} to ${flow.to}, application ${flow.app}. ${flow.why?.[rule.id] || plain}</p>`;
      q('tbody').innerHTML = ZONES.rules.map((r, i) => `<tr class="${i === n ? 'now' : i > n || !on[r.id] ? 'later' : ''}"><td><input type="checkbox" data-rule="${r.id}" aria-label="Rule ${r.id} on"${on[r.id] ? ' checked' : ''}${r.fixed ? ' disabled' : ''}></td><td><b>${r.id}</b></td><td><b class="${r.act === 'allow' ? 'ok' : 'no'}">${r.act}</b></td><td>${r.from} → ${r.to}</td><td>${r.what}</td></tr>`).join('');
    };
    box.onclick = e => { const b = e.target.closest('[data-flow]'); if (b) { flow = ZONES.flows.find(f => f.id === b.dataset.flow); show(true); } };
    box.onchange = e => { const r = e.target.dataset.rule; if (r) { on[r] = e.target.checked; show(true); q(`[data-rule="${r}"]`).focus(); } };
    FIGURES.resize = () => { if ((box.clientWidth < 620) !== narrow) show(false); };
    show(false);
  },

  box(box) {
    const ports = (x, y, n, rows = 1) => Array.from({ length: n * rows }, (_, i) => `<rect class="hole" x="${x + (i % n) * 10}" y="${y + (i / n | 0) * 10}" width="7" height="7"/>`).join('');
    const case_ = (x, y, w, h) => `<rect class="case" x="${x}" y="${y}" width="${w}" height="${h}" rx="3"/>`, ears = (y, h) => `<rect class="ear" x="4" y="${y}" width="6" height="${h}"/><rect class="ear" x="150" y="${y}" width="6" height="${h}"/>`;
    const MODELS = [
      ['Desktop', 'PA-400 and PA-500 Series', case_(38, 42, 84, 26) + ports(48, 52, 6) + '<circle class="led" cx="112" cy="55" r="3"/>', 'For branch offices. Many units go to sites without an engineer, so zero touch provisioning matters: someone plugs it in and it fetches its configuration.'],
      ['Small rack unit', 'PA-1400 Series', ears(44, 22) + case_(10, 44, 140, 22) + ports(20, 47, 8, 2) + '<circle class="led" cx="140" cy="55" r="3"/>', 'For large branches and small campuses. It can power access points and phones through its own ports, and supports virtual systems.'],
      ['Gateway', 'PA-3400 Series', ears(40, 30) + case_(10, 40, 140, 30) + ports(20, 46, 11, 2) + '<circle class="led" cx="140" cy="55" r="3"/>', 'Aimed at busy internet gateways. It has separate HA control ports and a high-speed HA port.'],
      ['Data centre', 'PA-5400 and PA-5500 Series', ears(28, 54) + case_(10, 28, 140, 54) + ports(20, 36, 12, 4) + '<circle class="led" cx="145" cy="36" r="3"/>', 'For data centres, large internet gateways and service providers. Ports and HA links differ between models, so read the hardware reference first.'],
      ['Chassis', 'PA-7500 Series', case_(35, 4, 90, 102) + [0, 1, 2, 3, 4, 5, 6].map(i => `<rect class="slot" x="41" y="${10 + i * 13}" width="78" height="10"/>`).join('') + ports(46, 12, 7) + ports(46, 38, 7) + ports(46, 64, 7), 'A 14-unit modular chassis. You add cards as traffic grows, and one slot is reserved for the management card.'],
      ['Software', 'VM-Series and CN-Series', '<path class="case" d="M45 82a22 22 0 0 1 2-44 30 30 0 0 1 57-4 24 24 0 0 1 12 48z"/>' + case_(58, 50, 44, 20) + ports(64, 57, 3), 'The same operating system without the box. VM-Series runs on hypervisors and in public clouds. CN-Series runs inside Kubernetes. Interfaces are virtual, but zones and rules work the same way.']];
    const PARTS = [
      ['MGT', 1, 'mgt', 'The management port. The web interface, SSH, updates and Panorama use it by default. Keep it on a private admin network and never face it to the internet.'],
      ['CONSOLE', 1, 'mgt', 'A direct serial connection. It still works when the network settings are wrong, so know where the cable is before you need it.'],
      ['HA', 2, 'ha', 'Links to a second firewall: HA1 for control and HA2 for sessions. Some models have dedicated ports, others combine them or borrow ordinary ports.'],
      ['ethernet1/1', 1, 'untrust', 'In this example, the internet connection. It belongs to the untrust zone. The name is only a label: your rules decide what may come in.'],
      ['1/2 and 1/4', 2, 'trust', 'In this example, users and internal servers. Both are in the trust zone, so traffic between them is allowed by default.'],
      ['1/3', 1, 'dmz', 'In this example, public servers. They get a zone of their own, so a hacked server cannot reach users directly.'],
      ['Unused', 4, 'none', 'A port that is not in a zone passes no traffic. If a new link is up but silent, check its zone first.']];
    box.innerHTML = `<h3>One operating system, many boxes</h3><p class="small">Choose a type. These are simplified drawings, not to scale and not exact port layouts.</p>
      <div id="models" role="group" aria-label="Firewall types">${MODELS.map((m, i) => `<button data-m="${i}"><svg viewBox="0 0 160 110" aria-hidden="true">${m[2]}</svg><b>${m[0]}</b><span>${m[1]}</span></button>`).join('')}</div><div class="told" id="mtold" role="status"></div>
      <h3>The front of a typical firewall</h3><p class="small">Choose a group of ports to see its job. Colours show the zone.</p>
      <div id="panel" role="group" aria-label="Ports">${PARTS.map((p, i) => `<button data-p="${i}" class="z-${p[2]}"><i>${'<u></u>'.repeat(p[1])}</i><span>${p[0]}</span></button>`).join('')}</div><div class="told" id="ptold" role="status"></div>
      <h3>What happens inside</h3><div id="planes"><div><b>Management plane</b><p>The office: web interface, commits, logs, reports and updates.</p><ul><li>Reached through MGT</li><li>If it is busy, the web interface is slow</li></ul></div><div><b>Data plane</b><p>The checkpoint: every user packet passes here.</p><ol><li>Which interface and zone did it enter?</li><li>Is it part of a known session?</li><li>Where does it go, and which zone is that?</li><li>Which rule matches first?</li><li>Which application is it, and is it safe?</li></ol></div></div>`;
    const pick = (a, list, i, out) => { box.querySelectorAll(`[data-${a}]`).forEach(b => b.setAttribute('aria-pressed', +b.dataset[a] === i)); box.querySelector(out).innerHTML = `<strong>${a === 'm' ? list[i][1] : list[i][0]}</strong><p>${list[i][3]}</p>`; };
    box.onclick = e => { const b = e.target.closest('button'); if (!b) return; if (b.dataset.m) pick('m', MODELS, +b.dataset.m, '#mtold'); else if (b.dataset.p) pick('p', PARTS, +b.dataset.p, '#ptold'); };
    pick('m', MODELS, 0, '#mtold'); pick('p', PARTS, 0, '#ptold');
  }
};
if (typeof globalThis !== 'undefined') Object.assign(globalThis, { ZONES, FIGURES });
