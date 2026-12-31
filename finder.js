// finder.js: the ION fault finder. FAULTS is a decision tree without DOM, so Node can test it.
// Node: { t: title, d: what to do, cmd: [commands], a: [[what you see, next node]] }. An end has `who` (who acts next) and no `a`; `see` names a lesson.
// Commands use {c} client, {a} app, {p} port, {w} WAN interface, {l} LAN interface.
const FAULTS = (() => {
  const wan = yes => ({ t: 'Does the circuit carry traffic?', d: 'Send from the WAN port itself, so that LAN and policy play no part. Some networks block ping. Try a second address before you decide. On a private circuit, use an address inside your own network.', cmd: ['ping {w} 8.8.8.8 args="-c 5"', 'tcpping {w} 8.8.8.8:443'], a: [['Answers come back', yes], ['Nothing comes back', 'x-circuit']] });
  const TUN = 'udp port 500 or udp port 4500 or esp';
  return {
  symptoms: [
    ['offline', 'The site shows as offline', 'The portal cannot see the ION', 'ctl'],
    ['nothing', 'Nobody at the site can work', 'No internet and no private apps', 'ports'],
    ['app', 'One app does not open', 'Everything else works', 'lan'],
    ['slow', 'Slow app or choppy voice', 'It works, but badly', 'lqm'],
    ['fabric', 'Data centre apps are unreachable', 'The fabric between IONs', 'fab'],
    ['prisma', 'The Prisma Access tunnel is down', 'Internet or SaaS through the cloud', 'sl'],
    ['large', 'Small works, large hangs', 'Logins work, file transfers stop', 'size'],
    ['ha', 'Trouble after an HA failover', 'The other ION took over', 'ha']],
  nodes: {
    // the ION and its controller
    ctl: { t: 'Is the ION connected to its controller?', d: 'You need console or local access for this. A site can work normally while the portal shows it as offline.', cmd: ['dump controller status', 'dump overview'], a: [['Connected', 'x-portal'], ['Not connected, or only partly', 'reach']] },
    reach: { t: 'Where does the connection stop?', d: 'This checks the address, the gateway and the certificates. Some models have no controller port. Name the interface that the ION uses instead.', cmd: ['debug controller reachability controller1', 'dump time status'], a: [['The address or gateway check fails', 'port'], ['A name does not resolve', 'x-dns'], ['A certificate fails, or the clock is wrong', 'x-clock'], ['Every check passes', 'x-support']] },
    port: { t: 'Is the WAN port ready?', d: 'Look for three things: State up, an Address, and a default Route.', cmd: ['dump interface status interface {w}'], a: [['The port is down', 'x-link'], ['Up, but no address or no route', 'x-addr'], ['Up, with address and route', 'wan1']] },
    wan1: wan('x-block443'),
    // the whole site
    ports: { t: 'Which ports are up?', d: 'Compare the list with your site drawing. Start with the port that should be up and is not.', cmd: ['dump interface status all', 'dump standingalarms'], a: [['The LAN port is down', 'x-lan'], ['The WAN port is down', 'x-link'], ['Both are up', 'lease']] },
    lease: { t: 'Do the users have an address?', d: 'If the ION is the DHCP server, look for the users in its leases. If another server does it, check an address on one laptop.', cmd: ['dump dhcp-server status', 'inspect dhcplease all'], a: [['No lease, or an address that starts with 169.254', 'x-dhcp'], ['The addresses are right', 'wan2']] },
    wan2: wan('lan'),
    // one app
    lan: { t: 'Does the user’s request reach the ION?', d: 'Capture on the LAN port while one user tries again. This splits the problem in two at once.', cmd: ['tcpdump {l} args="-c 20 host {c} and host {a}" show'], a: [['Nothing arrives', 'x-client'], ['The same SYN repeats, without an answer', 'flow'], ['A reset (RST) comes back', 'x-refused'], ['It connects, then stops', 'size']] },
    flow: { t: 'What did the ION do with it?', d: 'Read the security action and the chosen path. Then compare the path with the one you expect.', cmd: ['inspect flow brief srcv4={c}'], a: [['Denied by a security rule', 'x-deny'], ['It takes the wrong path', 'rule'], ['It uses the fabric to a data centre', 'fab'], ['It uses the Prisma Access tunnel', 'sl'], ['It goes straight to the internet', 'direct']] },
    rule: { t: 'What should policy do?', d: 'The first command simulates the decision and sends nothing. The second lists rules that the ION could not load.', cmd: ['inspect policy-mix lookup-flow prot-nm=tcp srcv4={c} dstv4={a} dstport={p}', 'inspect network-policy dropped'], a: [['The simulation picks another rule than you expect', 'x-rule'], ['The rule is on the dropped list', 'x-dropped'], ['The simulation is right, but the live flow differs', 'x-pathdown']] },
    direct: { t: 'Can the ION open the port itself?', d: 'This makes a real TCP connection from the WAN port.', cmd: ['tcpping {w} {a}:{p}'], a: [['It connects', 'x-nat'], ['It does not connect', 'x-far']] },
    // the fabric
    fab: { t: 'Which fabric tunnels are up?', d: 'Find the data centre in the Remote-Site column and read its Status.', cmd: ['dump vpn summary all'], a: [['All of them are down', 'wan3'], ['Some are down', 'vpn'], ['All are up', 'route']] },
    wan3: wan('vpn'),
    vpn: { t: 'What reason does the ION give?', d: 'Take the ID from the VepID column of the summary, and put it in place of the example.', cmd: ['dump vpn status VpnID=1650257699288022828'], a: [['Peer unreachable, or no clear reason', 'esp'], ['Something about a shared secret or key', 'x-secret'], ['The cipher is None', 'x-cipher']] },
    esp: { t: 'Do tunnel packets go both ways?', d: 'Fabric traffic uses UDP 4500 or plain ESP. Look at the direction, not the content.', cmd: ['tcpdump {w} args="-c 50 udp port 4500 or esp" show'], a: [['Only outgoing', 'x-block4500'], ['Both ways, and the tunnel is still down', 'x-support'], ['No packets at all', 'x-support']] },
    route: { t: 'Is there a route to the app?', d: 'The tunnel can be up while the prefix is missing.', cmd: ['dump routing prefix-reachability prefix={a}'], a: [['No route', 'x-route'], ['There is a route', 'dc']] },
    dc: { t: 'What happens at the data centre ION?', d: 'Run this on the data centre ION, on its LAN port, while the user tries again. That port may have a different number.', cmd: ['tcpdump {l} args="-c 20 host {c}" show'], a: [['The request leaves, and nothing returns', 'x-server'], ['The request never appears', 'x-between'], ['Answers return from the server', 'x-back']] },
    // Prisma Access
    sl: { t: 'What does ExtState say?', d: 'Find your tunnel in the list and read the ExtState column. It names the cause.', cmd: ['dump servicelink summary all'], a: [['parent_no_ip or lowerlayerdown', 'port'], ['peer_address_unresolved or invalid_service_endpoint', 'x-endpoint'], ['retransmit_send or retransmit_send_timeout', 'ike'], ['proposal_mismatch or transform_selector_mismatch', 'x-proposal'], ['An auth failure, or invalid_auth_param', 'x-auth'], ['Something about a certificate', 'x-cert'], ['liveliness_failed', 'x-live'], ['hold_down', 'x-flap'], ['tunnel_up', 'bytes']] },
    ike: { t: 'Does the peer answer at all?', d: 'Capture on the WAN port that carries this tunnel.', cmd: ['tcpdump {w} args="-c 50 ' + TUN + '" show'], a: [['Only outgoing', 'x-block500'], ['Answers do come back', 'x-ikelog']] },
    bytes: { t: 'Does the tunnel carry traffic both ways?', d: 'Take the SlDev name from the list. Run this twice, 30 seconds apart, while a user works.', cmd: ['dump servicelink stats sldev=sl1'], a: [['Only outgoing bytes grow', 'x-return'], ['Both grow', 'x-cloud'], ['Outgoing bytes do not grow', 'x-steer']] },
    // quality
    lqm: { t: 'Are the paths good?', d: 'Compare latency, jitter and loss for each path at the time of the complaint.', cmd: ['inspect lqm stats all'], a: [['One path is poor', 'x-onepath'], ['Every path is poor', 'x-allpaths'], ['All of them are good', 'queue']] },
    queue: { t: 'Is the circuit full, and does the ION know?', d: 'Compare the queues with the real load on the circuit.', cmd: ['inspect qos-bwc queue-history latest', 'dump qos-bwc config {w}'], a: [['The queues are busy, and this app waits', 'x-class'], ['The circuit is full, but the queues are empty', 'x-speed'], ['The circuit has room to spare', 'x-notwan']] },
    // size
    size: { t: 'Does the size of the packet matter?', d: 'Run these on the user’s laptop, not on the ION. They are for Windows. On Linux, use ping -M do -s with the same sizes.', cmd: ['ping -f -l 472 {a}', 'ping -f -l 1372 {a}'], a: [['The small one works and the large one fails', 'mtu'], ['Both work', 'lqm'], ['Neither works: ping may be blocked', 'mtu']] },
    mtu: { t: 'Is the port MTU larger than the circuit allows?', d: 'Ask the provider for the real value. Typical ones: 1500 for Ethernet, 1492 for PPPoE, 1428 or less for cellular.', cmd: ['dump interface config {w}', 'dump cellular status all'], a: [['The port is set too high', 'x-mtu'], ['It matches, or nobody knows', 'icmp']] },
    icmp: { t: 'Does a router report packets that are too big?', d: 'Start this and repeat the large transfer.', cmd: ['tcpdump {w} args="-v icmp[0] == 3 and icmp[1] == 4" show'], a: [['Reports arrive, with a size', 'x-mtu'], ['Nothing arrives', 'x-hole']] },
    // high availability
    ha: { t: 'Which ION is active?', d: 'Run it on both IONs and compare. Exactly one must be active.', cmd: ['dump spoke-ha status'], a: [['Exactly one is active', 'havpn'], ['Both are active', 'x-split'], ['Neither is active', 'x-none']] },
    havpn: { t: 'Did its tunnels come back?', d: 'Run this on the ION that is active now. Give it a minute after the failover.', cmd: ['dump vpn summary Status=Down', 'dump interface status all'], a: [['Some tunnels are still down', 'wan3'], ['All tunnels are up', 'arp']] },
    arp: { t: 'Do the clients send to the new ION?', d: 'Compare the gateway’s MAC address in the client’s ARP table with the active ION.', cmd: ['tcpdump {l} args="-c 20 -e arp" show'], a: [['Clients still use the old MAC address', 'x-arp'], ['The MAC address is right', 'lan']] },

    // ends
    'x-portal': { t: 'The ION is connected now', who: 'You', d: 'Check that you are looking at the right device and site, and reload the portal. If it drops again and again, watch the circuit under it.', see: 'ion-start' },
    'x-dns': { t: 'The ION cannot resolve names', who: 'Whoever runs DNS', d: 'Test the DNS server from this port. Correct the server address in the port settings or in DHCP, then check the controller status again.', cmd: ['dig {w} 8.8.8.8 example.com'], see: 'ion-dns' },
    'x-clock': { t: 'The clock or a certificate is wrong', who: 'You, then Palo Alto support', d: 'Certificates only work with the right time. Correct NTP first. If a certificate in dump overview has expired, open a support case.', see: 'ion-start' },
    'x-support': { t: 'Collect the evidence and open a support case', who: 'Palo Alto support', d: 'The simple causes are excluded. Send the output of these steps with exact times. Also check that external NAT addresses and ports are right on both sides.', cmd: ['dump-support all file=case_SITE_ION_TIME'], see: 'ion-capture' },
    'x-link': { t: 'The WAN port has no link', who: 'On site, then the circuit provider', d: 'Check the cable, the SFP and the provider’s box. Compare speed and duplex on both ends.', cmd: ['dump interface status interface {w}'], see: 'ion-cli' },
    'x-addr': { t: 'The WAN port has no address or no default route', who: 'You, then the circuit provider', d: 'With DHCP or PPPoE, the provider has not given you an address. With a static one, compare address, mask and gateway with the provider’s letter.', see: 'ion-cli' },
    'x-circuit': { t: 'The circuit does not carry traffic', who: 'The circuit provider', d: 'The port is up, but nothing comes back from outside. Open a ticket with the circuit number, your address and the time. Check that users have moved to the second circuit.', cmd: ['traceroute {w} 8.8.8.8'], see: 'ion-path' },
    'x-block443': { t: 'Something blocks the way to the controller', who: 'The firewall team in front of the ION', d: 'The internet works, but the controller does not answer. Allow TCP 443 out from the ION to the addresses that Palo Alto lists, and do not decrypt it.', see: 'ion-start' },
    'x-lan': { t: 'The LAN side is down', who: 'On site, or the switch team', d: 'Check the cable, the switch port and its VLAN. The ION cannot serve users that it cannot see.', see: 'ion-cli' },
    'x-dhcp': { t: 'Users get no address', who: 'Whoever runs DHCP', d: 'Check that the DHCP server or relay runs on the right interface, and that the pool still has free addresses.', cmd: ['dump dhcp-server config all', 'dump dhcpstat all'], see: 'dhcp' },
    'x-client': { t: 'The request never reaches the ION', who: 'The LAN or desktop team', d: 'Check the laptop’s address, gateway and VLAN, and what DNS returned for the app. If you use sub-interfaces, make sure that you captured on the parent port.', see: 'ion-capture' },
    'x-refused': { t: 'Something refuses the connection', who: 'The owner of the app, or the firewall team', d: 'The path works. A server without that service sends a reset, and so do some firewalls. Look at the TTL of the reset to see how far away the sender is.', see: 'tcp' },
    'x-deny': { t: 'A security rule on the ION blocks it', who: 'The owner of the security policy', d: 'Note the rule and the zones. If the app should be allowed, change the rule in the portal. Do not add a wide rule above it.', see: 'ion-fw' },
    'x-rule': { t: 'Another path rule matches first', who: 'The owner of the path policy', d: 'Compare the application name, the prefix filters and the order of the rules. A wrongly recognised application is a common reason.', see: 'ion-path' },
    'x-dropped': { t: 'The ION has no room for this rule', who: 'The owner of the path policy', d: 'The policy needs more resources than this ION has. Simplify the rules, then read the dropped list again.', see: 'ion-cli' },
    'x-pathdown': { t: 'The preferred path was not usable', who: 'You', d: 'Policy is right, so the ION moved the flow for a reason. Look for a path that is down or poor. An old flow can also stay where it started, so test with a new connection.', cmd: ['inspect lqm stats all', 'inspect wanpaths all'], see: 'ion-path' },
    'x-nat': { t: 'The ION can reach it, the user cannot', who: 'You, then the owner of the app', d: 'Check the NAT and security rules for this user. Then ask whether the app only accepts known source addresses.', see: 'ion-path' },
    'x-far': { t: 'The far end does not answer', who: 'The owner of the app', d: 'Other traffic uses this circuit without trouble. Try from another network. If that fails too, the app is down. If it works, something blocks your public address.', see: 'ion-cli' },
    'x-secret': { t: 'The two IONs do not share a current secret', who: 'You', d: 'The controller hands out secrets for about three days. Check that both IONs reach the controller and that both clocks are right.', cmd: ['dump controller status', 'dump time status'], see: 'ion-fabric' },
    'x-cipher': { t: 'The two sites have no common cipher', who: 'The owner of the site settings', d: 'Compare the ciphers of both sites in the portal and give them at least one in common. AES-GCM needs release 6.5.1 or later on both.', see: 'ion-fabric' },
    'x-block4500': { t: 'Your tunnel packets get no answer', who: 'The firewall team or the provider, at both ends', d: 'Allow UDP 4500 and ESP between the two addresses. If an ION is behind NAT, check its external address and that the port is forwarded to UDP 4500.', see: 'ion-fabric' },
    'x-route': { t: 'The route is missing', who: 'The routing team at the data centre', d: 'Follow the prefix backwards: from the core to the data centre ION, then into the fabric. Stop where it disappears.', cmd: ['dump routing peer received-routes all', 'dump routing peer advertised routes all'], see: 'ion-routing' },
    'x-server': { t: 'The fault is behind the data centre ION', who: 'The server or data centre firewall team', d: 'The request left the ION, and nothing came back. Check the server, the firewall in front of it and its route back to the branch network. Send them your capture.', see: 'ion-capture' },
    'x-between': { t: 'The request is lost between the two IONs', who: 'You, then Palo Alto support', d: 'Check that you captured at the right time and on the right port. Then read the flow and the security rules on the data centre ION.', cmd: ['inspect flow brief srcv4={c}'], see: 'ion-capture' },
    'x-back': { t: 'The answer is lost on the way back', who: 'You', d: 'The server did its part. Read the flow on both IONs, and look for answers that return by another data centre or another path.', cmd: ['inspect flow detail srcv4={c}'], see: 'ion-routing' },
    'x-endpoint': { t: 'The ION does not know whom to call', who: 'You, in the portal', d: 'The service endpoint is missing or has no usable address. Check the endpoint and, if it is a name, whether the ION can resolve it.', see: 'ion-tunnel' },
    'x-block500': { t: 'Nobody answers the first message', who: 'The firewall team or the provider', d: 'The secret has not been used yet, so leave it alone. Check the peer address, then allow UDP 500, UDP 4500 and ESP.', see: 'ion-tunnel' },
    'x-ikelog': { t: 'The peer answers, but the tunnel does not form', who: 'You and the Prisma Access admin', d: 'Read ExtState once more, because it may have changed. Then compare the exact time with the IKE messages in the Prisma Access logs.', cmd: ['dump servicelink status sldev=sl1'], see: 'ion-tunnel' },
    'x-proposal': { t: 'The settings do not match', who: 'You and the Prisma Access admin', d: 'If the state ends in _ike, compare the IKE settings. If it ends in _child, compare the ESP settings. For the selector, compare the networks. Change one side only.', cmd: ['dump servicelink status sldev=sl1', 'inspect servicelink conn all'], see: 'ion-tunnel' },
    'x-auth': { t: 'The secret or an ID is wrong', who: 'You and the Prisma Access admin', d: 'Compare the local ID, the remote ID and the secret on both sides. What is local on one side is remote on the other. Look for an override on this one tunnel.', cmd: ['dump servicelink status sldev=sl1'], see: 'ion-tunnel' },
    'x-cert': { t: 'A certificate is not accepted', who: 'The certificate owner', d: 'Read the state: expired, revoked, or issuer missing. Check the clock before you replace anything.', cmd: ['dump time status'], see: 'ion-tunnel' },
    'x-live': { t: 'The tunnel forms, but the probe fails', who: 'You and the Prisma Access admin', d: 'Encryption works. Check that the probe target answers, that Prisma Access allows the probe, and that the route back exists.', cmd: ['dump reachability-probe status all'], see: 'ion-tunnel' },
    'x-flap': { t: 'The tunnel went up and down too often', who: 'You, then the circuit provider', d: 'The ION pauses after three flaps in two minutes. Wait, then read the state that comes before hold_down. Look for loss on the circuit.', cmd: ['dump servicelink stats sldev=sl1', 'inspect lqm stats all'], see: 'ion-tunnel' },
    'x-return': { t: 'Traffic goes in and nothing comes back', who: 'The Prisma Access admin', d: 'The ION is doing its part. Check the traffic log in the cloud: is the session allowed, and does Prisma Access know the branch network?', see: 'ion-prisma' },
    'x-cloud': { t: 'The tunnel is healthy', who: 'The Prisma Access admin', d: 'Look for this user in the traffic, URL and decryption logs. If only one website fails, it may not accept the Prisma Access egress address.', see: 'ion-prisma' },
    'x-steer': { t: 'Policy does not send users into the tunnel', who: 'The owner of the path policy', d: 'The tunnel is up but unused. Simulate the flow and see which rule and path it gets.', cmd: ['inspect policy-mix lookup-flow prot-nm=tcp srcv4={c} dstv4={a} dstport={p}'], see: 'ion-path' },
    'x-onepath': { t: 'One path is poor', who: 'You, then the circuit provider', d: 'Move the app to a better path now, and send the provider the figures with times. Then check why the performance policy did not move it by itself: put your circuit’s ID in the command.', cmd: ['inspect performance-policy incidents type link-quality circuit=1697698664341010637 summary'], see: 'ion-path' },
    'x-allpaths': { t: 'Every path is poor', who: 'You, then the circuit provider', d: 'Look for what the paths share: a full circuit, a common last mile, or a busy ION. Check the load first, because it is the most likely cause.', cmd: ['inspect qos-bwc queue-history latest', 'dump device status'], see: 'ion-qos' },
    'x-class': { t: 'The app is in the wrong class', who: 'The owner of the QoS policy', d: 'Check which priority this flow gets, and whether its DSCP marking arrives at all.', cmd: ['inspect policy-mix lookup-flow prot-nm=tcp srcv4={c} dstv4={a} dstport={p}', 'inspect priority-policy hits default-rule-dscp all'], see: 'ion-qos' },
    'x-speed': { t: 'The configured speed is too high', who: 'You', d: 'The ION believes it has room, so the queue forms at the provider. Set the real speed of the circuit, up and down.', see: 'ion-qos' },
    'x-notwan': { t: 'The WAN is not the problem', who: 'The app, server or Wi-Fi team', d: 'Paths are good and the circuit has room. Capture one slow request on the LAN port. The gap between question and answer shows who is slow.', cmd: ['tcpdump {l} args="-s 128 -c 2000 host {c}" save file=slow.pcap'], see: 'ion-capture' },
    'x-mtu': { t: 'The port MTU is too large for this circuit', who: 'You, in a maintenance window', d: 'Set the MTU of the WAN port to what the circuit carries, and check the far end too. Test with a new connection, because old ones keep their size.', see: 'ion-mtu' },
    'x-hole': { t: 'Probably a black hole for large packets', who: 'You, then the provider or firewall team', d: 'Large packets may vanish without a report. Find the largest size that works from a laptop, set the MTU to fit, and ask that ICMP type 3, code 4 is let through. If size makes no difference, compare captures at both ends.', see: 'ion-mtu' },
    'x-split': { t: 'Both IONs believe they are active', who: 'You, urgently', d: 'They cannot hear each other. Check the HA control link and the switch between them. Take one of them out of service in a controlled way if users are affected.', cmd: ['dump spoke-ha config'], see: 'ion-ha' },
    'x-none': { t: 'No ION is active', who: 'You, urgently', d: 'Look at the effective priority on both. A tracked interface that is down can lower it on each side at once. Check the common switch and the circuits.', cmd: ['dump spoke-ha config', 'dump interface status all'], see: 'ion-ha' },
    'x-arp': { t: 'Clients still talk to the old ION', who: 'The LAN team', d: 'The new ION announces itself after a failover. Check whether the switch filters that message, and clear the ARP entry on one client as a test.', cmd: ['inspect system arp all'], see: 'ion-ha' } } };
})();

const FINDER = {
  first: { c: '10.20.0.15', a: '10.30.0.21', p: '443', w: '1', l: '2' }, vals: {}, names: { c: 'Client address', a: 'App address', p: 'App port', w: 'WAN interface', l: 'LAN interface' },
  trail: [], symptom: null, // trail: [node id, index of the answer]
  fill(s) { return s.replace(/\{([capwl])\}/g, (m, k) => this.vals[k] || this.first[k]); },
  set(k, v) { this.vals[k] = v.replace(/[^\w.:\/-]/g, '') || this.first[k]; }, // shared with the command sheet
  at() { const s = FAULTS.symptoms.find(x => x[0] === this.symptom); if (!s) return null; const t = this.trail.at(-1); return t ? FAULTS.nodes[t[0]].a[t[1]][1] : s[3]; },
  cmds(n, esc) { return (n.cmd || []).map(c => this.fill(c)).map(c => `<div class="fcmd"><code>${esc(c)}</code><button class="copy" data-t="${esc(c)}" aria-label="Copy: ${esc(c)}">Copy</button></div>`).join(''); },
  notes() {
    const s = FAULTS.symptoms.find(x => x[0] === this.symptom), n = FAULTS.nodes[this.at()], out = ['Symptom: ' + s[1]];
    this.trail.forEach(([id, i], k) => { const q = FAULTS.nodes[id]; out.push(`${k + 1}. ${q.t}`, ...q.cmd.map(c => '   ' + this.fill(c)), '   Seen: ' + q.a[i][0]); });
    if (n.who) out.push('Result: ' + n.t, 'Next: ' + n.who, n.d); return out.join('\n');
  },
  draw(box, esc) {
    const copy = (t, l) => `<button class="copy" data-t="${esc(t)}" aria-label="Copy: ${esc(t.slice(0, 80))}">${l}</button>`;
        const s = FAULTS.symptoms.find(x => x[0] === this.symptom);
    if (!s) { box.innerHTML = `<div id="fhead"><h2 tabindex="-1">ION fault finder</h2><p>Say what is wrong. You get one command at a time, and what you see decides the next one. At the end you know who has to act, and you have notes for the ticket.</p></div>
      <h3>What is the complaint?</h3><div id="symptoms">${FAULTS.symptoms.map(x => `<button data-sym="${x[0]}"><b>${esc(x[1])}</b><span>${esc(x[2])}</span></button>`).join('')}</div>`; return; }
    const id = this.at(), n = FAULTS.nodes[id], les = n.see && LESSONS.find(l => l.id === n.see);
    box.innerHTML = `<div id="fhead"><p class="small">ION fault finder</p><h2 tabindex="-1">${esc(s[1])}</h2></div>
      <details id="fvals"${this.trail.length ? '' : ' open'}><summary>Your addresses, used in the commands</summary><div>${Object.entries(this.names).map(([k, v]) => `<label for="fv-${k}">${v}<input id="fv-${k}" data-v="${k}" value="${esc(this.vals[k] || this.first[k])}" autocomplete="off" spellcheck="false"></label>`).join('')}</div><p class="small">They stay on this page and are forgotten when you close it.</p></details>
      <ol id="trail">${this.trail.map(([t, i], k) => { const q = FAULTS.nodes[t]; return `<li><b>${esc(q.t)}</b><span>${esc(q.a[i][0])}</span><button data-back="${k}" aria-label="Change the answer to: ${esc(q.t)}">Change</button></li>`; }).join('')}</ol>
      <section id="fnow" class="${n.who ? 'end' : ''}">${n.who ? '<p class="small">Most likely</p>' : `<p class="small">Check ${this.trail.length + 1}</p>`}<h3>${esc(n.t)}</h3><p>${esc(n.d)}</p><div id="fcmds">${this.cmds(n, esc)}</div>
      ${n.who ? `<p id="fwho"><span>Next to act</span><b>${esc(n.who)}</b></p><div class="fbtn">${les ? `<a href="#${les.id}">Open the lesson: ${esc(les.n)}</a>` : ''}<span id="fnotes">${copy(this.notes(), 'Copy notes for the ticket')}</span></div>` : `<h4>What do you see?</h4><div id="answers">${n.a.map(([t], i) => `<button data-ans="${i}">${esc(t)}</button>`).join('')}</div>`}</section>
      <div class="fbtn">${this.trail.length ? '<button data-back="last">Back one step</button>' : ''}<button data-restart>Choose another complaint</button></div>
      <p class="small">The commands come from Palo Alto’s ION CLI reference and incident guide, but have not been run on a real ION for this course. None of them changes the configuration. Pings and connection tests send a little traffic, and captures and support bundles write a file. The filters with args do not work in 6.4.2 and 6.5.1.</p>`;
  },
  start(box, esc) {
    const go = () => { this.draw(box, esc); const h = this.trail.length ? box.querySelector('#fnow h3') : box.querySelector('h2'); h.tabIndex = -1; h.focus({ preventScroll: true }); (this.trail.length ? box.querySelector('#fnow') : box).scrollIntoView({ block: this.trail.length ? 'nearest' : 'start' }); };
    box.addEventListener('click', async e => {
      const b = e.target.closest('button'); if (!b) return; const d = b.dataset;
      if (d.t) { const was = b.textContent; try { await navigator.clipboard.writeText(d.t); b.textContent = 'Copied'; } catch { b.textContent = 'Select the text to copy it'; } setTimeout(() => { b.textContent = was; }, 1500); return; }
      if (d.sym) { this.symptom = d.sym; this.trail = []; } else if (d.ans) this.trail.push([this.at(), +d.ans]);
      else if (d.back) this.trail.length = d.back === 'last' ? this.trail.length - 1 : +d.back; else { this.symptom = null; this.trail = []; }
      go();
    });
    box.addEventListener('input', e => {
      const k = e.target.dataset.v; if (!k) return; this.set(k, e.target.value);
      box.querySelector('#fcmds').innerHTML = this.cmds(FAULTS.nodes[this.at()], esc);
      const nb = box.querySelector('#fnotes button'); if (nb) nb.dataset.t = this.notes();
    });
    this.draw(box, esc);
  }
};
if (typeof globalThis !== 'undefined') Object.assign(globalThis, { FAULTS, FINDER });
