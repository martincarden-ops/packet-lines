// app.js: the interface. Lessons are data (lessons/*.js) and packets.js encodes them.
{
const $ = s => document.querySelector(s), esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const CATS = { all: 'All', core: 'Core', app: 'Services', sec: 'Security', ent: 'Enterprise', fw: 'Palo Alto NGFW', sase: 'Prisma SASE and ION' };
const calm = matchMedia('(prefers-reduced-motion: reduce)');
const store = { get(k, d) { try { return JSON.parse(localStorage.getItem('packet-lines:' + k)) ?? d; } catch { return d; } }, set(k, v) { try { localStorage.setItem('packet-lines:' + k, JSON.stringify(v)); } catch {} } };
let cat = 'all', view = store.get('view', 'map'), done = store.get('done', {}), answers = store.get('answers', {});
let lesson, packets, events, at = 0, playing = false, timer = 0, frame = 0, picked = -1, seen;

/* ---------- lesson list ---------- */
function drawList() {
  const q = $('#search').value.trim().toLowerCase();
  const hit = l => (cat === 'all' || l.c === cat) && (!q || [l.id, l.n, l.s, ...Object.values(l.f)].join(' ').toLowerCase().includes(q));
  $('#cats').innerHTML = Object.entries(CATS).map(([k, n]) => `<button data-c="${k}" aria-pressed="${k === cat}">${n} ${k === 'all' ? LESSONS.length : LESSONS.filter(l => l.c === k).length}</button>`).join('');
  const L = LESSONS.filter(hit);
  $('#list').innerHTML = L.map((l, i) => `${l.c !== L[i - 1]?.c ? `<h3 class="${l.c}">${CATS[l.c]}</h3>` : ''}<a href="#${l.id}" class="${l.c}${done[l.id] ? ' done' : ''}"${l === lesson ? ' aria-current="page"' : ''}><b>${esc(l.n)}</b><span>${esc(l.s)}</span></a>`).join('') || '<p>No protocol matches. Try a port number or a shorter word.</p>';
  const n = LESSONS.filter(l => done[l.id]).length, a = LESSONS.filter(l => answers[l.id] === 0).length;
  $('#progress').textContent = `${n} of ${LESSONS.length} lessons finished, ${a} incident questions right`;
}

/* ---------- open a lesson ---------- */
function open(id) {
  stop(); lesson = LESSONS.find(l => l.id === id) || LESSONS[0]; packets = encodeLesson(lesson); seen = new Set();
  events = lesson.st.flatMap((s, i) => { const p = packets.map((x, n) => [x, n]).filter(([x]) => x.step === i); return p.length ? p.map(([, n]) => ({ step: i, p: n })) : [{ step: i, p: -1 }]; });
  document.body.className = lesson.c; tools(); $('#rail').classList.remove('open'); $('#menu').setAttribute('aria-expanded', 'false');
  $('#group').textContent = CATS[lesson.c]; $('#title h2').textContent = lesson.n; $('#title p').textContent = lesson.intro;
  $('#facts').innerHTML = `<h3>At a glance</h3><dl>${Object.entries(lesson.f).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl><p class="small">OSI layer</p><div id="osi">${[1, 2, 3, 4, 5, 6, 7].map(n => `<span${n === lesson.L ? ' class="on"' : ''}>${n}</span>`).join('')}</div>`;
  $('#packets tbody').innerHTML = packets.map((p, i) => `<tr data-p="${i}"><td><button aria-label="Show packet ${i + 1}">${i + 1}</button></td><td>${p.time.toFixed(4)}</td><td>${esc(p.src)}</td><td>${esc(p.dst)}</td><td>${esc(p.proto)}</td><td>${esc(p.info)}</td><td>${p.size}</td></tr>`).join('');
  const fig = $('#fig'); fig.innerHTML = ''; fig.onclick = fig.onchange = FIGURES.resize = null; if (lesson.fig) FIGURES[lesson.fig](fig);
  drawJob(); drawList(); go(0, false);
}
function drawJob() {
  const cmds = lesson.cli.join('\n');
  $('#job').innerHTML = `<div><section><h3>On the job</h3><ul>${lesson.ops.map(o => `<li>${esc(o)}</li>`).join('')}</ul></section>
  <section><h3>Try it on your own network</h3><pre>${esc(cmds)}</pre><button class="copy" data-t="${esc(cmds)}">Copy commands</button><p class="small" style="margin-top:14px">Wireshark display filter</p><pre>${esc(lesson.wf)}</pre><button class="copy" data-t="${esc(lesson.wf)}">Copy filter</button>${lesson.doc ? `<p class="small" style="margin-top:14px">Check against the vendor documentation</p><ul>${lesson.doc.map(([t, u]) => `<li><a href="${esc(u)}">${esc(t)}</a></li>`).join('')}</ul>` : ''}</section>
  <section id="quiz"></section>${lesson.ref ? `<section id="ref"><h3>${esc(lesson.ref.title)}</h3><p class="small">${esc(lesson.ref.note)}</p>${lesson.ref.warn ? `<div class="warn"><strong>${lesson.ref.plain ? 'Know this before you decide' : 'Before you run these on a live device'}</strong><ul>${lesson.ref.warn.map(w => `<li>${esc(w)}</li>`).join('')}</ul></div>` : ''}${lesson.ref.groups.map(([h, rows]) => `<h4>${esc(h)}</h4>${rows.map(([c, w]) => `<div class="cmd${lesson.ref.plain ? ' plain' : ''}">${lesson.ref.plain ? `<b>${esc(c)}</b>` : `<code>${esc(c)}</code>`}<span>${esc(w)}</span>${lesson.ref.plain ? '' : `<button class="copy" data-t="${esc(c)}" aria-label="Copy: ${esc(c)}">Copy</button>`}</div>`).join('')}`).join('')}</section>` : ''}${lesson.code ? drawCode(lesson.code) : ''}</div>`;
  drawQuiz();
}
function drawCode({ file, title, note, steps, use, info }) {
  const run = use.map(([c, w]) => `<div class="cmd"><code>${esc(c)}</code><span>${esc(w)}</span><button class="copy" data-t="${esc(c)}" aria-label="Copy: ${esc(c)}">Copy</button></div>`).join('');
  return `<section id="code"><h3>${esc(title)}</h3><p>${esc(note)}</p><p><button class="copy" data-t="${esc(SCRIPTS[file])}">Copy the script</button> <a href="https://martincarden-ops.github.io/packet-lines/tools/${esc(file)}" download>Download ${esc(file)}</a></p><h4>To use it at work</h4><ol>${steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol><h4>Commands</h4>${run}${info.map(([h, rows]) => `<h4>${esc(h)}</h4>${rows.map(([a, b]) => `<div class="cmd plain"><b>${esc(a)}</b><span>${esc(b)}</span></div>`).join('')}`).join('')}<h4>The script</h4><pre tabindex="0" aria-label="${esc(file)}">${esc(SCRIPTS[file])}</pre></section>`;
}
function drawQuiz() {
  const [q, opts, why] = lesson.q, a = answers[lesson.id], shift = hash(lesson.id) % 3; // option 0 is always right in the data
  $('#quiz').innerHTML = `<h3>Incident question</h3><p>${esc(q)}</p>${[0, 1, 2].map(i => (i + shift) % 3).map(i => `<button data-a="${i}"${a !== undefined ? ' disabled' : ''} class="${a === undefined ? '' : i === 0 ? 'right' : i === a ? 'wrong' : ''}">${esc(opts[i])}</button>`).join('')}${a === undefined ? '' : `<p><strong>${a === 0 ? 'Correct.' : 'Not this one.'}</strong> ${esc(why)}</p><button class="again">Ask me again</button>`}`;
}

/* ---------- moving through events ---------- */
function go(i, animate = true) {
  cancelAnimationFrame(frame); at = Math.max(0, Math.min(events.length - 1, i)); const e = events[at], s = lesson.st[e.step]; picked = -1; seen.add(at);
  $('#step').innerHTML = `<div id="dots">${lesson.st.map((x, n) => `<button data-s="${n}" aria-label="Step ${n + 1}: ${esc(x[0])}" class="${n < e.step ? 'past' : ''}"${n === e.step ? ' aria-current="step"' : ''}></button>`).join('')}</div><p class="small">Step ${e.step + 1} of ${lesson.st.length}</p><h3>${esc(s[0])}</h3><p>${esc(s[1])}</p>`;
  $('#prev').disabled = at === 0; $('#next').disabled = at === events.length - 1;
  const cur = e.p >= 0 ? e.p : events.slice(0, at).findLast(x => x.p >= 0)?.p ?? -1;
  document.querySelectorAll('#packets tbody tr').forEach((r, n) => { r.className = (n === e.p ? 'now ' : n > cur ? 'later ' : '') + (packets[n].lost ? 'lost' : ''); });
  if (events.length === seen.size && !done[lesson.id]) { done[lesson.id] = 1; store.set('done', done); drawList(); }
  drawBytes(); draw(animate);
}
function stop() { playing = false; clearTimeout(timer); $('#play').textContent = 'Play'; }
function tick() {
  const speed = +$('#speed').value, first = !at || events[at - 1].step !== events[at].step;
  timer = setTimeout(() => { if (at < events.length - 1) { go(at + 1); tick(); } else stop(); }, (first ? 5200 : 2300) / speed);
}
function play() { if (playing) return stop(); if (at === events.length - 1) go(0); else go(at); playing = true; $('#play').textContent = 'Pause'; tick(); }

/* ---------- map ---------- */
// lesson.map: first chain is the main line; later chains branch off it on free grid places.
function layout() {
  const chains = lesson.map.split(',').map(c => c.trim().split('-')), pos = {}, links = [], used = new Set();
  const put = (k, x, y) => { pos[k] = [x, y]; used.add(x + ',' + y); };
  chains[0].forEach((k, i) => put(k, i, 0));
  for (const c of chains) c.forEach((k, i) => {
    if (i) links.push([c[i - 1], k]);
    if (pos[k]) return; const [x, y] = pos[c[i - 1]], max = chains[0].length - 1;
    const spot = (y ? [[1, 0], [-1, 0]] : [[1, -1], [1, 1], [0, -1], [0, 1], [-1, -1], [-1, 1]]).map(([a, b]) => [x + a, y + b]).find(([a, b]) => a >= 0 && a <= max && !used.has(a + ',' + b)) || [x + 1, y || 1];
    put(k, ...spot);
  });
  return { pos, links };
}
function route(links, a, b) {
  const q = [[a]], been = new Set([a]);
  while (q.length) { const p = q.shift(), k = p.at(-1); if (k === b) return p; for (const [x, y] of links) for (const n of x === k ? [y] : y === k ? [x] : []) if (!been.has(n)) { been.add(n); q.push([...p, n]); } }
  return [a, b];
}
function draw(animate) { view === 'seq' ? drawSeq() : drawMap(animate); document.querySelectorAll('#views button').forEach(b => b.setAttribute('aria-pressed', b.dataset.v === view)); }
function drawMap(animate) {
  const { pos, links } = layout(), W = $('#canvas').clientWidth, xs = Object.values(pos).map(p => p[0]), ys = Object.values(pos).map(p => p[1]);
  const cols = Math.max(...xs), top = Math.min(...ys), rows = Math.max(...ys) - top, small = W < 560, pad = small ? 38 : 74, rowH = small ? 112 : 128;
  const H = rows * rowH + 170, X = k => pad + pos[k][0] * (W - 2 * pad) / Math.max(1, cols), Y = k => 88 + (pos[k][1] - top) * rowH;
  // 45-degree bend between rows, as on a metro map
  const leg = (a, b) => { const dy = Y(b) - Y(a), dx = X(b) - X(a), d = Math.min(Math.abs(dx), Math.abs(dy)), sx = Math.sign(dx), sy = Math.sign(dy); if (!dy || !dx) return [[X(b), Y(b)]];
    return Math.abs(pos[a][1]) <= Math.abs(pos[b][1]) ? [[X(a) + sx * d, Y(a) + sy * d], [X(b), Y(b)]] : [[X(b) - sx * d, Y(b) - sy * d], [X(b), Y(b)]]; };
  const line = p => p.slice(1).reduce((r, k, i) => [...r, ...leg(p[i], k)], [[X(p[0]), Y(p[0])]]).map(x => x.map(n => n.toFixed(1))).join(' L');
  const p = packets[events[at].p], path = p ? route(links, p.from, p.to) : [];
  const words = s => small ? s.split(' ') : [s];
  $('#canvas').innerHTML = `<svg width="${W}" height="${H}" role="img" aria-label="${esc(p ? `${p.proto} from ${NODES[p.from][0]} to ${NODES[p.to][0]}: ${p.info}` : 'Network map')}">
    ${links.map(l => `<path class="track off" d="M${line(l)}"/>`).join('')}${p ? `<path id="run" class="track" d="M${line(path)}"/>` : links.map(l => `<path class="track" d="M${line(l)}"/>`).join('')}
    ${Object.keys(pos).map(k => { const n = words(NODES[k][0]), lw = Math.max(...n.map(w => w.length * 7.6), small ? 0 : NODES[k][1].length * 7) + 10; return `${pos[k][1] < 0 ? `<rect class="patch" x="${X(k) - lw / 2}" y="${Y(k) + 19}" width="${lw}" height="${n.length * 16 + (small || !NODES[k][1] ? 6 : 24)}"/>` : ''}<circle class="stop${p && (k === p.from || k === p.to) ? ' on' : ''}" cx="${X(k)}" cy="${Y(k)}" r="13"/>${n.map((w, i) => `<text x="${X(k)}" y="${Y(k) + 35 + i * 16}" text-anchor="middle">${esc(w)}</text>`).join('')}${small ? '' : `<text class="ip" x="${X(k)}" y="${Y(k) + 53}" text-anchor="middle">${NODES[k][1]}</text>`}`; }).join('')}
    ${p ? `<g class="train${p.lost ? ' lost' : ''}"><rect rx="6" height="30" y="-52"/><text text-anchor="middle" y="-32"></text></g>` : ''}</svg>`;
  if (!p) return;
  const g = $('.train'), t = g.querySelector('text'), r = g.querySelector('rect'), run = $('#run'), len = run.getTotalLength();
  const cap = small ? 18 : 38; let s = p.proto === 'TCP' ? p.info.replace(/ Seq=.*/, '') : p.info; if (s.length > cap) s = s.slice(0, cap - 1) + '…'; t.textContent = s;
  const w = t.getComputedTextLength() + 22; r.setAttribute('width', w); r.setAttribute('x', -w / 2);
  const end = p.lost ? .5 : 1, place = f => { const q = run.getPointAtLength(len * f), x = Math.max(w / 2 + 2, Math.min(W - w / 2 - 2, q.x)); g.setAttribute('transform', `translate(${x} ${q.y})`); };
  if (p.lost) t.textContent = s;
  if (!animate || calm.matches) return place(end);
  const t0 = performance.now(), ms = 1300 / +$('#speed').value;
  const move = now => { if (!g.isConnected) return; const f = Math.min(1, Math.max(0, now - t0) / ms); place(end * (f < .5 ? 2 * f * f : 1 - 2 * (1 - f) * (1 - f))); if (f < 1) frame = requestAnimationFrame(move); };
  place(0); frame = requestAnimationFrame(move);
}

/* ---------- sequence ---------- */
function drawSeq() {
  const order = [...new Set(lesson.map.split(/[-,\s]+/))].filter(k => packets.some(p => p.from === k || p.to === k)), box = $('#canvas');
  const W = Math.max(box.clientWidth, order.length * 130), X = k => 65 + order.indexOf(k) * (W - 130) / Math.max(1, order.length - 1), cur = events[at].p, H = packets.length * 44 + 70;
  const last = cur >= 0 ? cur : events.slice(0, at).findLast(e => e.p >= 0)?.p ?? -1;
  box.innerHTML = `<svg width="${W}" height="${H}" role="group" aria-label="Sequence of packets">${order.map(k => `<line class="life" x1="${X(k)}" x2="${X(k)}" y1="34" y2="${H}"/><text x="${X(k)}" y="20" text-anchor="middle">${esc(NODES[k][0])}</text>`).join('')}
  ${packets.map((p, i) => { const y = 74 + i * 44, a = X(p.from), b0 = X(p.to), b = p.lost ? (a + b0) / 2 : b0, d = Math.sign(b - a), room = Math.max(12, Math.abs(b0 - a) / 7.2 | 0), s = p.info.replace(/ Seq=.*/, ''), t = s.length > room ? s.slice(0, room - 1) + '…' : s;
    return `<g class="msg${i === cur ? ' now' : i > last ? ' later' : ''}${p.lost ? ' lost' : ''}" data-p="${i}"><title>${esc(p.proto + ': ' + p.info)}</title><rect x="${Math.min(a, b0)}" y="${y - 26}" width="${Math.abs(b0 - a)}" height="40" fill="transparent"/><line x1="${a}" y1="${y}" x2="${b - d * 12}" y2="${y}"/><path d="M${b} ${y}l${-d * 14} -8v16z"/><text x="${(a + b0) / 2}" y="${y - 8}" text-anchor="middle">${esc(t)}</text></g>`; }).join('')}</svg>`;
}

/* ---------- bytes ---------- */
function drawBytes() {
  const p = packets[events[at].p];
  if (!p) { $('#bytes').innerHTML = '<h3>Packet bytes</h3><p>No packet moves in this step. Press Next, or choose a packet from the table.</p>'; return; }
  let layer = '';
  $('#bytes').innerHTML = `<h3>${esc(p.proto)}, ${p.size} bytes</h3><p class="small">Choose a byte or a field to match them up. Dots stand for bytes that are encrypted, random or too long to show.</p><div id="hex">${p.fields.map((f, i) => {
    if (f.bytes.includes(null)) return `<i class="run" data-f="${i}">${f.bytes.length > 2 ? '·· × ' + f.bytes.length : '·· ··'}</i>`;
    const max = 96, b = f.bytes.slice(0, max).map(x => `<i data-f="${i}">${x.toString(16).padStart(2, '0')}</i>`).join(''); return b + (f.bytes.length > max ? `<i class="run" data-f="${i}">+${f.bytes.length - max}</i>` : ''); }).join('')}</div>
    <div id="fields">${p.fields.map((f, i) => { const h = f.layer !== layer ? `<h4>${esc(layer = f.layer)}</h4>` : ''; return `${h}<button data-f="${i}"><span>${esc(f.name)}</span><span>${esc(f.value || (f.bytes.length <= 8 ? hx(f.bytes) : f.bytes.length + ' bytes'))}</span>${f.note ? `<small>${esc(f.note)}</small>` : ''}</button>`; }).join('')}</div>`;
}
function pick(i, from) {
  picked = picked === i ? -1 : i;
  document.querySelectorAll('#bytes [data-f]').forEach(e => e.classList.toggle('on', +e.dataset.f === picked));
  const box = $(from === 'hex' ? '#fields' : '#hex'), t = box.querySelector('.on'); if (t) box.scrollTop += t.getBoundingClientRect().top - box.getBoundingClientRect().top - 40;
}

/* ---------- ION fault finder (finder.js) and command sheet (sheet.js) ---------- */
const TOOLS = { 'fault-finder': ['finder', FINDER], 'ion-commands': ['sheet', SHEET] };
function tools(on) { for (const [id] of Object.values(TOOLS)) { $('#' + id).hidden = id !== on; $('#to' + id).toggleAttribute('aria-current', id === on); if (id === on) $('#to' + id).setAttribute('aria-current', 'page'); } }
function tool([id, T]) {
  stop(); cancelAnimationFrame(frame); lesson = null; document.body.className = 'sase finding ' + id + 'ing'; T.draw($('#' + id), esc); tools(id);
  $('#rail').classList.remove('open'); $('#menu').setAttribute('aria-expanded', 'false'); drawList(); scrollTo(0, 0);
}
const show = () => { const id = location.hash.slice(1); if (Object.hasOwn(TOOLS, id)) return tool(TOOLS[id]); const was = !lesson; open(id); if (was) scrollTo(0, 0); };

/* ---------- events ---------- */
const toPacket = n => { stop(); go(events.findIndex(e => e.p === n)); };
$('#search').addEventListener('input', drawList);
$('#cats').addEventListener('click', e => { const b = e.target.closest('button'); if (b) { cat = b.dataset.c; drawList(); } });
$('#menu').addEventListener('click', () => $('#menu').setAttribute('aria-expanded', $('#rail').classList.toggle('open')));
$('#views').addEventListener('click', e => { const b = e.target.closest('button'); if (b) { view = b.dataset.v; store.set('view', view); draw(false); } });
$('#play').addEventListener('click', play);
$('#next').addEventListener('click', () => { stop(); go(at + 1); });
$('#prev').addEventListener('click', () => { stop(); go(at - 1); });
$('#reset').addEventListener('click', () => { stop(); go(0); });
$('#step').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (b) { stop(); go(events.findIndex(x => x.step === +b.dataset.s)); $(`#dots [data-s="${b.dataset.s}"]`).focus(); } });
$('#packets tbody').addEventListener('click', e => { const r = e.target.closest('tr'); if (r) toPacket(+r.dataset.p); });
$('#canvas').addEventListener('click', e => { const g = e.target.closest('.msg'); if (g) toPacket(+g.dataset.p); });
$('#bytes').addEventListener('click', e => { const f = e.target.closest('[data-f]'); if (f) pick(+f.dataset.f, f.closest('#hex') ? 'hex' : 'list'); });
$('#job').addEventListener('click', async e => {
  const b = e.target.closest('button'); if (!b) return;
  if (b.dataset.t) { const was = b.textContent; try { await navigator.clipboard.writeText(b.dataset.t); b.textContent = 'Copied'; } catch { b.textContent = 'Select the text to copy it'; } setTimeout(() => { b.textContent = was; }, 1500); return; }
  if (b.dataset.a) answers[lesson.id] = +b.dataset.a; else delete answers[lesson.id];
  store.set('answers', answers); drawQuiz(); drawList();
});
document.addEventListener('keydown', e => {
  if (e.ctrlKey || e.metaKey || e.altKey || e.target.matches('input,select')) return;
  if (!lesson && e.key !== '/') return;
  if (e.key === 'ArrowRight') { stop(); go(at + 1); } else if (e.key === 'ArrowLeft') { stop(); go(at - 1); }
  else if (e.key === ' ' && !e.target.closest('button,a')) play(); else if (e.key === '/') { $('#rail').classList.add('open'); $('#search').focus(); } else return;
  e.preventDefault();
});
addEventListener('hashchange', show);
let width = 0; const sizer = new ResizeObserver(() => { const w = $('#canvas').clientWidth; if (w && lesson && w !== width) { width = w; draw(false); FIGURES.resize?.(); } });
FINDER.start($('#finder'), esc); SHEET.start($('#sheet'), esc); show(); sizer.observe($('#canvas'));
}
