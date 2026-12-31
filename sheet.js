// sheet.js: the ION command sheet (#ion-commands), one printed A4 page. No facts of its own: test.js checks that every command also stands in a lesson or in the fault finder.
// Commands use the same placeholders and values as the fault finder: {c} client, {a} app, {p} port, {w} WAN interface, {l} LAN interface.
const SHEET = {
  groups: [
    ['Start here', [['dump overview', 'Version, state, controller, ports'], ['dump standingalarms', 'Every open alarm'], ['dump software status', 'Running version']]],
    ['Controller', [['dump controller status', 'Connected or not'], ['debug controller reachability controller1', 'Where the connection stops'], ['dump time status', 'Clock and time source']]],
    ['Ports and local network', [['dump interface status all', 'Links and addresses'], ['dump interface status interface {w}', 'One port, with its route'], ['dump interface config {w}', 'MTU and settings'], ['inspect system arp all', 'Neighbours it has learned'], ['inspect dhcplease all', 'Leases given to users']]],
    ['Names', [['dump dnsservice config dns-forward-config', 'Which domain goes to which server'], ['dig {w} 8.8.8.8 example.com', 'DNS through one port']]],
    ['One user, one app', [['inspect flow brief srcv4={c}', 'App, rules and chosen path'], ['inspect flow detail srcv4={c}', 'State of the path'], ['inspect policy-mix lookup-flow prot-nm=tcp srcv4={c} dstv4={a} dstport={p}', 'What policy would decide'], ['inspect app-map filter dstv4={a} dstport={p}', 'Name stored for this address']]],
    ['Policy', [['inspect network-policy dropped', 'Path rules that did not fit'], ['dump security-policy config zones all', 'Zones and their ports'], ['dump security-policy config policy-rules action=deny', 'Rules that block'], ['dump nat summary', 'Active translations']]],
    ['Fabric and quality', [['dump vpn summary Status=Down', 'Tunnels that are down'], ['inspect lqm stats all', 'Latency, jitter, loss, MOS'], ['inspect qos-bwc queue-history latest', 'Queues in the last minute']]],
    ['Prisma Access tunnel', [['dump servicelink summary all', 'Status and ExtState'], ['dump servicelink status sldev=sl1', 'IDs, settings and probe'], ['dump servicelink stats sldev=sl1', 'Bytes in and out: run it twice']]],
    ['Routing', [['dump routing peer status all', 'BGP sessions'], ['dump routing prefix-reachability prefix={a}', 'Path and next hop']]],
    ['High availability', [['dump spoke-ha status', 'Active or not, and why'], ['dump spoke-ha failover-timeline', 'How long a failover took']]],
    ['Test from the ION', [['ping {w} 8.8.8.8 args="-c 5"', 'Basic reachability'], ['tcpping {w} {a}:{p}', 'A real TCP connection'], ['traceroute {w} 8.8.8.8', 'Where it stops']]],
    ['Capture and evidence', [['tcpdump {l} args="-c 20 host {c}" show', 'One user, LAN side'], ['tcpdump {w} args="-c 50 udp port 500 or udp port 4500 or esp" show', 'Tunnel traffic, WAN side'], ['dump-support all file=case_SITE_ION_TIME', 'Bundle for a support case']]],
    ['Careful: these affect traffic', [['clear flows srcv4={c} dstv4={a}', 'Cuts the matching flows'], ['debug bounce interface={w}', 'Port down for five seconds']], 'risk']],
  text() { return this.groups.map(([h, rows]) => [h, ...rows.map(([c, w]) => `  ${FINDER.fill(c)}\n      ${w}`)].join('\n')).join('\n\n'); },
  draw(box, esc) {
    const alone = window.self === window.top; // a framed page cannot print
    box.innerHTML = `<div id="shead"><h2 tabindex="-1">ION command sheet</h2><p>The commands you need most, on one page. Enter your addresses once and every command uses them.</p></div>
      <div class="vals">${Object.entries(FINDER.names).map(([k, v]) => `<label for="sv-${k}">${v}<input id="sv-${k}" data-v="${k}" value="${esc(FINDER.vals[k] || FINDER.first[k])}" autocomplete="off" spellcheck="false"></label>`).join('')}</div>
      <div class="fbtn"><button data-all>Copy the whole sheet</button>${alone ? '<button data-print>Print on one page</button>' : '<a href="https://martincarden-ops.github.io/packet-lines/#ion-commands">Open the printable version</a>'}</div>
      <div id="sgroups">${this.groups.map(([h, rows, risk]) => `<section class="${risk || ''}"><h3>${esc(h)}</h3>${rows.map(([c, w]) => `<button data-c="${esc(c)}"><code>${esc(FINDER.fill(c))}</code><span>${esc(w)}</span></button>`).join('')}</section>`).join('')}</div>
      <p class="small" id="snote">Choose a command to copy it. sl1 is your tunnel’s name in the SlDev column. dump works with every role, inspect needs Super or Read Only, and most debug and clear commands need Super. Filters with args do not work in 6.4.2 and 6.5.1. The commands come from Palo Alto’s ION CLI reference and have not been run on a real ION for this course.</p>`;
  },
  start(box, esc) {
    const say = (el, t) => { const was = el.textContent; el.textContent = t; setTimeout(() => { el.textContent = was; }, 1500); };
    box.addEventListener('click', async e => {
      const b = e.target.closest('button'); if (!b) return; if ('print' in b.dataset) return print();
      const all = 'all' in b.dataset, el = all ? b : b.querySelector('span'); if (el.dataset.busy) return; el.dataset.busy = 1; setTimeout(() => { delete el.dataset.busy; }, 1600);
      try { await navigator.clipboard.writeText(all ? this.text() : FINDER.fill(b.dataset.c)); say(el, 'Copied'); } catch { say(el, 'Select the text to copy it'); }
    });
    box.addEventListener('input', e => { const k = e.target.dataset.v; if (!k) return; FINDER.set(k, e.target.value); box.querySelectorAll('[data-c]').forEach(b => { b.querySelector('code').textContent = FINDER.fill(b.dataset.c); }); });
  }
};
if (typeof globalThis !== 'undefined') Object.assign(globalThis, { SHEET });
