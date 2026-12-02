/* NetSentinel hands-on lab: Packet Tracer style device windows (Physical / Config / Desktop / CLI),
   guided experiments, and the simulation panel that moves every packet hop by hop across the map. */
"use strict";

/* ================================================================== simulation panel (event list) */
const TL = { steps: [], events: [], i: -1, playing: false, speed: 1, token: 0, clock: 0 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function hopMs() { return NS.hopMs * TL.speed; }

function stepEdges(s) {
  return (s.tree && s.tree.length) ? s.tree : (s.path || []).slice(1).map((b, i) => [s.path[i], b, i]);
}

function tlLoad(steps, caption) {
  TL.steps = steps; TL.i = -1; TL.token++; TL.events = []; TL.clock = 0;
  $("#tlCaption").textContent = caption || "";
  if (steps.length) $("#timeline").classList.remove("collapsed");
  $("#tlSteps").innerHTML = "";
  $("#tlDetail").innerHTML = steps.length ? `<div class="empty">Packets will appear in the event list as they move.</div>`
    : `<div class="empty">No packets were sent for this command (it only reads the device's own tables).</div>`;
}

function addEvents(k) {
  const s = TL.steps[k];
  const p = PROTO[s.kind] || PROTO.icmp;
  const edges = stepEdges(s);
  const per = (s.ms || edges.length * 0.4) / Math.max(1, edges.length) / 1000;
  const rows = edges.length ? edges.map(([a, b]) => [a, b]) : [[s.path && s.path[0], s.path && s.path[0]]];
  const ol = $("#tlSteps");
  for (const [a, b] of rows) {
    TL.clock += Math.max(per, 0.001);
    const li = document.createElement("li");
    li.dataset.k = k;
    li.innerHTML = `<span class="vis" style="background:${p.c}"></span><span class="tm">${TL.clock.toFixed(3)}</span>
      <span class="dv">${esc(a ? NS.nodes[a].label : "-")}</span><span class="dv">${esc(b ? NS.nodes[b].label : "-")}</span>
      <span class="ty" style="color:${p.c}">${s.kind === "fail" ? "DROP" : p.t}</span>`;
    li.title = `${s.label}: ${s.info}`;
    li.onclick = () => { tlPause(); tlShow(k, true); };
    ol.appendChild(li);
  }
  ol.scrollTop = ol.scrollHeight;
}

function tlShow(k, animate) {
  if (k < 0 || k >= TL.steps.length) return Promise.resolve();
  TL.i = k;
  if (!$(`#tlSteps li[data-k="${k}"]`)) addEvents(k);
  $$("#tlSteps li").forEach((li) => li.classList.toggle("on", +li.dataset.k === k));
  const s = TL.steps[k];
  const atDev = (s.path && s.path.length) ? s.path[s.path.length - 1] : s.drop ? s.drop.at : null;
  const layers = (s.layers || []).map((L) => `<div class="layer"><h5>${esc(L.name)}</h5><table>${L.rows.map(([a, b]) => `<tr><td>${esc(a)}</td><td>${esc(b)}</td></tr>`).join("")}</table></div>`).join("");
  const route = (s.path || []).length > 1 ? s.path.map((x) => NS.nodes[x].label).join(" > ") : "";
  $("#tlDetail").innerHTML = `
    <div class="layers"><div class="pdu-title">PDU information${atDev ? ` at ${esc(NS.nodes[atDev].label)}` : ""}</div>${layers || `<div class="small">No packet left the device for this event.</div>`}</div>
    <div class="notes"><h6>${esc(s.label)}</h6><p class="small" style="margin:0 0 6px">${esc(s.info)}</p>
      ${route ? `<p class="small" style="margin:0 0 6px"><b>Route:</b> ${esc(route)}</p>` : ""}
      <ul>${(s.notes || []).map((n) => `<li>${esc(n)}</li>`).join("")}</ul>
      ${s.drop ? `<div class="drop">Dropped at ${esc(NS.nodes[s.drop.at] ? NS.nodes[s.drop.at].label : s.drop.at)}: ${esc(s.drop.reason)}</div>` : ""}</div>`;
  return animate ? animateStep(s) : Promise.resolve();
}

function tlPlay(steps, caption, onStep) {
  tlLoad(steps, caption);
  TL.playing = true; $("#tlPlay").innerHTML = "&#10074;&#10074;";
  const token = TL.token;
  NS.labBusy = true;
  return new Promise(async (resolve) => {
    for (let k = 0; k < steps.length; k++) {
      while (!TL.playing && token === TL.token) await sleep(120);
      if (token !== TL.token) { NS.labBusy = false; return resolve(); }
      await tlShow(k, true);
      const s = steps[k];
      if (s.assign) NS.flashLabel(s.assign.dev, s.assign.ip);
      if (onStep) onStep(k, s);
      await sleep(hopMs() * 0.25);
    }
    TL.playing = false; $("#tlPlay").innerHTML = "&#9654;";
    NS.labBusy = false;
    resolve();
  });
}
function tlPause() { TL.playing = false; $("#tlPlay").innerHTML = "&#9654;"; }

/* envelope that travels hop by hop, like a PDU in simulation mode */
function envelope(kind) {
  const p = PROTO[kind] || PROTO.icmp;
  const g = el("g", { opacity: 0, class: "env" }, NS.gPkt);
  el("rect", { x: -12, y: -8, width: 24, height: 16, rx: 2.5, fill: p.c, stroke: "#fff", "stroke-width": 1.6 }, g);
  el("path", { d: "M-12 -8 L0 1.5 L12 -8", stroke: "#fff", "stroke-width": 1.4, fill: "none" }, g);
  const t = el("text", { x: 0, y: -12, class: "env-label" }, g);
  t.textContent = p.t;
  return g;
}

function arriveRing(id, color) {
  const [x, y] = NS.P(id);
  const c = el("circle", { cx: x, cy: y, r: 16, class: "arrive", stroke: color, opacity: .9 }, NS.gGlow);
  const t0 = performance.now();
  (function grow(now) {
    const t = (now - t0) / 500;
    if (t >= 1) { c.remove(); return; }
    c.setAttribute("r", 16 + t * 16); c.setAttribute("opacity", 0.9 * (1 - t));
    requestAnimationFrame(grow);
  })(t0);
}

function animateStep(s) {
  const hop = hopMs(), pause = hop * 0.35, slot = hop + pause;
  const color = (PROTO[s.kind] || PROTO.icmp).c;
  const edges = stepEdges(s);
  const glow = [];
  if ((s.path || []).length > 1) {
    glow.push(el("polyline", { points: s.path.map((id) => NS.P(id).join(",")).join(" "), class: "path-glow", stroke: color }, NS.gGlow));
  }
  if (!edges.length) {
    const at = s.drop ? s.drop.at : (s.path || [])[0];
    if (at) dropMark(at);
    return sleep(hop * 1.4).then(() => glow.forEach((g) => g.remove()));
  }
  const main = new Set((s.path || []).slice(1).map((b, i) => `${s.path[i]}>${b}`));
  const maxD = Math.max(...edges.map((e) => e[2]));
  const t0 = performance.now();
  const items = edges.map(([a, b, d]) => ({ g: envelope(s.kind), a: NS.P(a), b: NS.P(b), bid: b, d, side: main.size > 0 && !main.has(`${a}>${b}`), arrived: false }));
  return new Promise((resolve) => {
    function frame(now) {
      for (const it of items) {
        const t = (now - t0 - it.d * slot) / hop;
        if (t < 0) continue;
        const tt = Math.min(1, t);
        const e = tt < 0.5 ? 2 * tt * tt : 1 - Math.pow(-2 * tt + 2, 2) / 2;
        const x = it.a[0] + (it.b[0] - it.a[0]) * e, y = it.a[1] + (it.b[1] - it.a[1]) * e;
        it.g.setAttribute("transform", `translate(${x} ${y}) scale(${it.side ? 0.75 : 1})`);
        // the envelope waits on the device during the pause, then disappears when the next hop starts
        const gone = t > 1 + pause / hop;
        it.g.setAttribute("opacity", gone ? 0 : it.side ? 0.6 : 1);
        if (t >= 1 && !it.arrived) { it.arrived = true; if (!it.side) arriveRing(it.bid, color); }
      }
      if (now - t0 < maxD * slot + hop + pause * 0.6) requestAnimationFrame(frame);
      else {
        items.forEach((it) => it.g.remove());
        if (s.drop) dropMark(s.drop.at);
        setTimeout(() => glow.forEach((g) => g.remove()), 200);
        resolve();
      }
    }
    requestAnimationFrame(frame);
  });
}

function dropMark(id) {
  if (!NS.nodes[id]) return;
  const [x, y] = NS.P(id);
  const g = el("g", { transform: `translate(${x + 22} ${y - 22})` }, NS.gPkt);
  el("circle", { r: 11, fill: "#fff", stroke: "#e5484d", "stroke-width": 2.5 }, g);
  el("path", { d: "M-4.5 -4.5 L4.5 4.5 M4.5 -4.5 L-4.5 4.5", class: "drop-mark", style: "stroke-width:3" }, g);
  setTimeout(() => g.remove(), 2600);
}

/* ================================================================== device windows (Packet Tracer style) */
const WIN = {};
const HOST_CHIPS = (id) => {
  const c = NS.state && NS.state.lab.cfg[id];
  const gw = c && c.gw ? c.gw : "192.168.10.1";
  if (NS.nodes[id].zone === "internet") return ["ping 203.0.113.11", "ping 192.168.20.11", "tracert 203.0.113.11", "ping google.com"];
  return ["ipconfig", "ipconfig /all", `ping ${gw}`, "ping 192.168.20.11", "ping portal.campus.edu", "tracert google.com", "nslookup portal.campus.edu", "arp -a", "ipconfig /renew"];
};
const CLI_CHIPS = (id) => {
  if (id === "r1") return ["show ip route", "show ip arp", "show ip dhcp binding", "show access-lists", "show ip interface brief", "show running-config", "ping 192.168.40.22"];
  if (id === "fw") return ["show xlate", "show ip route", "show ip arp", "show ip interface brief", "ping 192.168.20.11"];
  if (id === "isp") return ["show ip route", "show ip arp", "ping 203.0.113.11"];
  if (id === "guest_ap") return ["show dot11 associations", "show mac address-table", "show running-config"];
  return ["show mac address-table", "show vlan brief", "show spanning-tree", "show running-config"];
};
const APPS = [
  ["ipcfg", "IP Configuration", `<rect x="4" y="6" width="32" height="22" rx="3" fill="#2a4560"/><rect x="7" y="9" width="26" height="16" fill="#8fc3ec"/><text x="20" y="21" font-size="9" text-anchor="middle" fill="#10314c" font-weight="700">IP</text><rect x="14" y="29" width="12" height="3" fill="#2a4560"/>`],
  ["term", "Command Prompt", `<rect x="3" y="6" width="34" height="26" rx="3" fill="#111"/><path d="M8 13 l5 4 l-5 4" stroke="#fff" stroke-width="2" fill="none"/><rect x="15" y="20" width="9" height="2" fill="#fff"/>`],
  ["web", "Web Browser", `<circle cx="20" cy="19" r="13" fill="#e8f1fb" stroke="#2f6fe4" stroke-width="2"/><path d="M7 19 h26 M20 6 c-7 8 -7 18 0 26 M20 6 c7 8 7 18 0 26" stroke="#2f6fe4" stroke-width="1.6" fill="none"/>`],
];

/* Device windows live in a dock that replaces the side panel, so the map stays fully visible
   while packets move. "Back to Lab" folds the dock to one bar; its chips reopen a device. */
const DOCK = { active: null };
function dockRender() {
  const ids = Object.keys(WIN);
  const side = $(".side"), layout = $(".layout");
  side.classList.toggle("dock-open", ids.length > 0 && !DOCK.min);
  side.classList.toggle("dock-min", ids.length > 0 && !!DOCK.min);
  layout.classList.toggle("docked", ids.length > 0 && !DOCK.min);
  $("#dock").hidden = ids.length === 0;
  $("#dockTabs").innerHTML = ids.length < 2 ? `<span class="dock-hint">${DOCK.min ? esc(NS.nodes[ids[0]] ? NS.nodes[ids[0]].label + " is open" : "") : "Device window"}</span>` : ids.map((id) => `<button class="${id === DOCK.active && !DOCK.min ? "on" : ""}" data-id="${id}"><svg viewBox="-28 -22 60 44">${NS.icon(NS.nodes[id].kind)}</svg>${esc(NS.nodes[id].label)}</button>`).join("");
  $$("#dockTabs button").forEach((b) => b.onclick = () => NS.openDevice(b.dataset.id));
  const hint = $("#dockTabs .dock-hint"); if (hint && DOCK.min) { hint.style.cursor = "pointer"; hint.onclick = () => NS.openDevice(ids[0]); }
  ids.forEach((id) => WIN[id].el.classList.toggle("on", id === DOCK.active));
  $("#dockMin").textContent = DOCK.min ? "Show device" : "Back to Lab";
  $$(".dev").forEach((g) => g.classList.remove("sel"));
  if (DOCK.active && !DOCK.min && NS.devEls[DOCK.active]) NS.devEls[DOCK.active].g.classList.add("sel");
  // the map's size changes with the dock; let the browser re-layout before anything measures it
  window.dispatchEvent(new Event("resize"));
}
function closeWin(id) {
  if (!WIN[id]) return;
  WIN[id].el.remove(); delete WIN[id];
  if (DOCK.active === id) DOCK.active = Object.keys(WIN).pop() || null;
  dockRender();
}

NS.openDevice = function (id, tab) {
  NS.sel = id;
  DOCK.active = id; DOCK.min = false;
  if (WIN[id]) { dockRender(); if (tab) WIN[id].show(tab); return WIN[id]; }
  const n = NS.nodes[id];
  const host = n.is_host;
  const tabs = host ? [["phys", "Physical"], ["config", "Config"], ["desk", "Desktop"]] : [["phys", "Physical"], ["config", "Config"], ["cli", "CLI"]];
  const w = document.createElement("div");
  w.className = "win";
  w.innerHTML = `<div class="win-bar"><div class="win-title"><svg viewBox="-28 -22 60 44"><defs>${DEFS}</defs>${NS.icon(n.kind)}</svg><span>${esc(n.label)}<small>${esc(n.role || "")}</small></span></div>
    <button class="win-close" data-close title="Close ${esc(n.label)}">&times;</button></div>
    <div class="win-tabs">${tabs.map(([k, t]) => `<button data-t="${k}">${t}</button>`).join("")}</div>
    <div class="win-body">${tabs.map(([k]) => `<div class="win-page" data-p="${k}"></div>`).join("")}</div>`;
  $("#windows").appendChild(w);
  const W = { id, el: w, host, history: [], hpos: 0, app: null };
  WIN[id] = W;
  W.show = (k) => {
    // "term", "web" and "ipcfg" are apps inside the Desktop tab
    let t = k;
    if (host && ["term", "web", "ipcfg"].includes(k)) { t = "desk"; openApp(W, k); }
    if (!host && k === "term") t = "cli";
    $$(".win-tabs button", w).forEach((b) => b.classList.toggle("on", b.dataset.t === t));
    $$(".win-page", w).forEach((p) => p.classList.toggle("on", p.dataset.p === t));
    if (t === "phys") renderPhysical(W);
    if (t === "config") host ? renderIp(W, $('[data-p="config"]', w), true) : renderRouterConfig(W);
    if (t === "desk" && !["term", "web", "ipcfg"].includes(k)) openApp(W, W.app);
    if ((t === "cli") || (t === "desk" && W.app === "term")) setTimeout(() => { const i = $(".win-page.on input.cmd", w); if (i) i.focus(); }, 30);
  };
  $$(".win-tabs button", w).forEach((b) => b.onclick = () => W.show(b.dataset.t));
  $("[data-close]", w).onclick = () => closeWin(id);
  if (host) buildDesktop(W); else buildTerm(W, $('[data-p="cli"]', w));
  dockRender();
  W.show(tab || (host ? "desk" : "cli"));
  return W;
};

/* ------------------------------------------------------------------ Desktop tab with apps */
function buildDesktop(W) {
  const page = $('[data-p="desk"]', W.el);
  page.innerHTML = `<div class="desk-grid">${APPS.map(([k, t, svg]) => `<button class="app" data-app="${k}"><svg viewBox="0 0 40 38">${svg}</svg><span>${t}</span></button>`).join("")}</div>
    ${APPS.map(([k, t]) => `<div class="app-view" data-v="${k}"><div class="app-bar"><span>${t}</span><button title="Close ${t}">&times;</button></div><div class="app-body"></div></div>`).join("")}`;
  $$(".app", page).forEach((b) => b.onclick = () => openApp(W, b.dataset.app));
  $$(".app-bar button", page).forEach((b) => b.onclick = () => openApp(W, null));
  buildTerm(W, $('[data-v="term"] .app-body', page));
  buildBrowser(W, $('[data-v="web"] .app-body', page));
}

function openApp(W, k) {
  const page = $('[data-p="desk"]', W.el);
  if (!page) return;
  W.app = k;
  $(".desk-grid", page).style.display = k ? "none" : "";
  $$(".app-view", page).forEach((v) => v.classList.toggle("on", v.dataset.v === k));
  if (k === "ipcfg") renderIp(W, $('[data-v="ipcfg"] .app-body', page), false);
  if (k === "term") setTimeout(() => { const i = $('[data-v="term"] input.cmd', page); if (i) i.focus(); }, 30);
}

/* ------------------------------------------------------------------ Physical tab */
async function renderPhysical(W) {
  const d = await api(`/api/lab/device/${W.id}`);
  const page = $('[data-p="phys"]', W.el);
  const net = NS.state ? NS.state.net.links : [];
  const ports = NS.links.filter((l) => l.a === W.id || l.b === W.id).map((l) => {
    const me = l.a === W.id ? l.pa : l.pb, other = l.a === W.id ? l.b : l.a;
    const s = net.find((x) => (x.a === l.a && x.b === l.b) || (x.a === l.b && x.b === l.a)) || {};
    const cable = s.cable || l.need, wrong = cable !== l.need;
    const st = s.cut ? ["down", "Unplugged"] : wrong ? ["down", "Down (wrong cable)"] : (l.kind === "backup" && s.stp !== "forwarding") ? ["block", `Blocked by STP (${s.stp})`] : s.up === false ? ["down", "Down"] : ["up", "Up"];
    const sel = l.need === "wireless" ? `<span class="small">Wireless</span>` :
      `<select class="cable-sel${wrong ? " bad" : ""}" data-a="${l.a}" data-b="${l.b}" aria-label="Cable type to ${esc(NS.nodes[other].label)}">
        <option value="straight" ${cable === "straight" ? "selected" : ""}>Straight-through</option><option value="crossover" ${cable === "crossover" ? "selected" : ""}>Crossover</option></select>`;
    return `<tr><td><span class="led ${st[0]}"></span>${esc(me)}</td><td>${esc(NS.nodes[other].label)}<div class="small">${esc(l.kind)}${l.kind === "trunk" ? " 802.1Q" : ""}, ${l.cap} Mbps</div></td><td>${sel}</td><td>${st[1]}</td></tr>`;
  }).join("");
  const wifi = NS.state && NS.state.net.wifi[W.id];
  page.innerHTML = `<div class="phys">
    <div class="phys-img"><svg viewBox="-34 -26 68 52"><defs>${DEFS}</defs>${NS.icon(d.kind)}</svg><div><b>${esc(d.label)}</b><br><span class="small">${esc(d.role)}</span><br><span class="power"><span class="led up"></span>Power on</span></div></div>
    <table class="ports"><tr><th>Port</th><th>Connected to</th><th>Cable</th><th>Link</th></tr>${ports}</table>
    <div class="cable-rule"><b>Which cable?</b> Unlike devices (PC, server, router or access point to a switch) use a <b>straight-through</b> cable. Like devices (switch to switch, router to router, PC or server to a router, router to the firewall) use a <b>crossover</b> cable. The wrong type keeps the link down: this lab has no auto-MDIX, as in the study modules.</div>
    ${wifi ? `<p class="small">Wi-Fi: ${wifi.rssi} dBm at ${wifi.dist_m} m from GUEST-AP (${wifi.connected ? "associated" : "out of range"}). Drag the device on the map to move it.</p>` : ""}
    ${W.id === "intern" ? `<button class="run" id="physPlug">${d.unplugged ? "Plug in the network cable" : "Unplug the cable"}</button>` : ""}
    <div class="msg physMsg"></div>
  </div>`;
  $$(".cable-sel", page).forEach((sel) => sel.onchange = async () => {
    const r = await api("/api/control", { action: "cable", a: sel.dataset.a, b: sel.dataset.b, cable: sel.value });
    const m = $(".physMsg", page);
    const name = sel.value === "straight" ? "straight-through" : "crossover";
    if (r.reason) toast("Wrong cable: link down", r.reason.charAt(0).toUpperCase() + r.reason.slice(1) + ".", "bad");
    else toast("Link up", `The ${name} cable is the right type for these devices.`, "ok");
    await NS.refreshNow();
    renderPhysical(W);
  });
  if ($("#physPlug", page)) $("#physPlug", page).onclick = async () => { await NS.plugIntern(); renderPhysical(W); };
}

function renderRouterConfig(W) {
  const n = NS.nodes[W.id];
  const page = $('[data-p="config"]', W.el);
  page.innerHTML = `<div class="ipcfg"><div class="grid"><label>Display name</label><input type="text" value="${esc(n.label)}" disabled>
    <label>Role</label><div class="small">${esc(n.role)}</div></div>
    <h4 style="margin:16px 0 6px">Interfaces</h4><ul class="small">${(n.ifaces || []).map((i) => `<li><code>${esc(i)}</code></li>`).join("")}</ul>
    <p class="small">Use the CLI tab to look inside: routing table, ARP table, DHCP bindings, MAC table ...</p></div>`;
}

/* ------------------------------------------------------------------ Command Prompt / CLI */
function prompt(W) { return W.host ? "C:\\>" : `${NS.nodes[W.id].label}#`; }

function buildTerm(W, holder) {
  const chips = W.host ? HOST_CHIPS(W.id) : CLI_CHIPS(W.id);
  const intro = W.host ? `NetSentinel PC Command Line 1.0` : `${NS.nodes[W.id].label} - IOS Command Line Interface\nPress ? for the list of show commands.\n`;
  holder.innerHTML = `${W.host ? "" : `<div class="cli-head">IOS Command Line Interface</div>`}
    <div class="term ${W.host ? "pc" : "cisco"}"><div class="out"></div>
    <div class="term-line"><span class="pr">${esc(prompt(W))}</span><input class="cmd" spellcheck="false" autocomplete="off" aria-label="Command"></div></div>
    <div class="cmd-chips">${chips.map((c) => `<button>${esc(c)}</button>`).join("")}</div>`;
  W.term = $(".term", holder);
  W.out = $(".out", holder);
  W.print = (text, cls) => { const d = document.createElement("div"); if (cls) d.className = cls; d.textContent = text; W.out.appendChild(d); W.term.scrollTop = W.term.scrollHeight; };
  W.print(intro);
  const inp = $("input", holder);
  $$(".cmd-chips button", holder).forEach((b) => b.onclick = () => runTyped(W, b.textContent));
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { const v = inp.value; inp.value = ""; runCommand(W, v); }
    else if (e.key === "ArrowUp") { if (W.history.length) { W.hpos = Math.max(0, W.hpos - 1); inp.value = W.history[W.hpos] || ""; } e.preventDefault(); }
    else if (e.key === "ArrowDown") { W.hpos = Math.min(W.history.length, W.hpos + 1); inp.value = W.history[W.hpos] || ""; e.preventDefault(); }
  });
  W.term.addEventListener("click", () => inp.focus());
}

async function runTyped(W, cmd) {
  W.show("term");
  const inp = $("input.cmd", W.term);
  inp.value = "";
  for (const ch of cmd) { inp.value += ch; await sleep(22); }
  await sleep(120);
  inp.value = "";
  return runCommand(W, cmd);
}

let busy = false;
async function runCommand(W, cmd) {
  cmd = cmd.trim();
  W.print(`${prompt(W)}${W.host ? "" : ""}${cmd}`, "in");
  if (!cmd) return;
  W.history.push(cmd); W.hpos = W.history.length;
  if (cmd.toLowerCase() === "cls") { W.out.innerHTML = ""; return; }
  if (busy) { W.print("(another command is still running - wait a moment)", "why"); return; }
  busy = true;
  try {
    const r = await api("/api/lab/exec", { dev: W.id, cmd });
    if (r.error) { W.print(r.error, "bad"); return; }
    const lines = (r.lines || []).slice();
    // the device already echoed the command after its prompt; don't print it twice
    if (lines.length && /[#>]\s*/.test(lines[0]) && lines[0].replace(/\s+/g, "").endsWith(cmd.replace(/\s+/g, ""))) lines.shift();
    const cls = (l) => /Reply from .* time|Success rate is [1-9]|!!!!|Trace complete/.test(l) ? "ok" : /timed out|unreachable|failure|could not|conflict|error|\.\.\.\.\./i.test(l) ? "bad" : "";
    const isPing = /^ping\s/i.test(cmd) && W.host;
    const live = /^(ping|tracert|traceroute|ipconfig\s+\/(renew|release)|nslookup)/i.test(cmd);
    if (isPing) {
      // print the header now, then one "Reply from" line each time a reply packet reaches this PC
      while (lines.length && !/^(Reply|Request|PING)/.test(lines[0])) W.print(lines.shift(), "");
      const replies = [];
      while (lines.length && /^(Reply|Request|PING)/.test(lines[0])) replies.push(lines.shift());
      const steps = r.steps || [];
      const isLastReply = (k) => /^ICMP Echo Reply/.test(steps[k].label) && !(steps[k + 1] && steps[k + 1].label === steps[k].label);
      if (steps.length) await tlPlay(steps, `${NS.nodes[W.id].label}: ${cmd}`, (k) => { if (isLastReply(k) && replies.length && /^Reply/.test(replies[0])) W.print(replies.shift(), "ok"); });
      else tlLoad([], `${NS.nodes[W.id].label}: ${cmd}`);
      for (const l of replies) { W.print(l, cls(l)); await sleep(90); }
      for (const l of lines) W.print(l, cls(l));
    } else {
      if (live && lines.length) W.print(lines.find((l) => l.trim()) || "");
      if (r.steps && r.steps.length) await tlPlay(r.steps, `${NS.nodes[W.id].label}: ${cmd}`);
      else tlLoad([], `${NS.nodes[W.id].label}: ${cmd}`);
      const rest = live ? lines.slice(lines.findIndex((l) => l.trim()) + 1) : lines;
      for (const l of rest) { W.print(l, cls(l)); if (live) await sleep(50); }
    }
    if (r.metrics) W.print(`Performance: round-trip time ${r.metrics.rtt_avg} ms on average (one way about ${r.metrics.one_way} ms), jitter ${r.metrics.jitter} ms, ${r.metrics.hops} router hop(s).`, "why");
    if (r.explain) W.print(`Why: ${r.explain}`, "why");
    W.print("");
    if (/renew|release/i.test(cmd)) setTimeout(() => refreshIpViews(W), 300);
  } finally { busy = false; }
}
NS.runOn = (id, cmd) => { const W = NS.openDevice(id, "term"); return runTyped(W, cmd); };

/* ------------------------------------------------------------------ IP settings (Config tab and IP Configuration app) */
function refreshIpViews(W) {
  if (!WIN[W.id]) return;
  const c = $('[data-p="config"].on', W.el); if (c) renderIp(W, c, true);
  const a = $('[data-v="ipcfg"].on .app-body', W.el); if (a) renderIp(W, a, false);
}

async function renderIp(W, page, asConfig) {
  const d = await api(`/api/lab/device/${W.id}`);
  const c = d.cfg || {};
  const internet = d.zone === "internet";
  const ifname = W.id.startsWith("g_") ? "Wireless0" : "FastEthernet0";
  page.innerHTML = `<div class="ipcfg">
    ${asConfig ? `<div class="cfg-head">Interface ${ifname}</div>` : ""}
    ${d.unplugged ? `<div class="msg on err" style="margin:0 0 12px">The network cable is not plugged in. <button class="run plugBtn" style="margin-left:8px">Plug in cable</button></div>` : ""}
    ${!d.connected && !d.unplugged ? `<div class="msg on err" style="margin:0 0 12px">${W.id.startsWith("g_") ? "Out of Wi-Fi range - drag the device closer to the access point." : "No network link (a cable is cut)."}</div>` : ""}
    <div class="modes">
      <label class="radio"><input type="radio" name="m${W.id}${asConfig}" value="dhcp" ${c.mode === "dhcp" ? "checked" : ""} ${internet ? "disabled" : ""}> DHCP</label>
      <label class="radio"><input type="radio" name="m${W.id}${asConfig}" value="static" ${c.mode !== "dhcp" ? "checked" : ""}> Static</label>
    </div>
    <div class="grid">
      <label>IPv4 Address</label><input type="text" data-f="ip" value="${esc(c.ip || "")}">
      <label>Subnet Mask</label><input type="text" data-f="mask" value="${esc(c.mask || "255.255.255.0")}">
      <label>Default Gateway</label><input type="text" data-f="gw" value="${esc(c.gw || "")}">
      <label>DNS Server</label><input type="text" data-f="dns" value="${esc(c.dns || "")}">
      <label>MAC Address</label><input type="text" value="${esc(d.mac)}" disabled>
    </div>
    <div class="actions"><button class="run applyIp">${c.mode === "dhcp" ? "Request address (DHCP)" : "Apply"}</button></div>
    <div class="msg ipMsg"></div>
    <div class="try"><b>Try this:</b> choose Static, set the default gateway to <code>192.168.${d.vlan || 10}.254</code> (a router that does not exist) and apply. Ping a device in your own network, then one in another network. Choose DHCP to fix it.</div>
  </div>`;
  const radios = $$(`input[type=radio]`, page);
  const setMode = () => {
    const dhcp = $(`input[type=radio]:checked`, page).value === "dhcp";
    $$("[data-f]", page).forEach((f) => (f.disabled = dhcp));
    $(".applyIp", page).textContent = dhcp ? "Request address (DHCP)" : "Apply";
  };
  radios.forEach((r) => r.onchange = setMode); setMode();
  if ($(".plugBtn", page)) $(".plugBtn", page).onclick = () => NS.plugIntern();
  $(".applyIp", page).onclick = async () => {
    const mode = $(`input[type=radio]:checked`, page).value;
    const f = (k) => $(`[data-f="${k}"]`, page).value;
    const r = await api("/api/lab/config", { dev: W.id, mode, ip: f("ip"), mask: f("mask"), gw: f("gw"), dns: f("dns") });
    if (r.steps && r.steps.length) await tlPlay(r.steps, `${NS.nodes[W.id].label}: ${mode === "dhcp" ? "DHCP request" : "static address"}`);
    const text = (r.lines && r.lines.length && mode === "dhcp" ? r.lines.filter((l) => /IPv4|Autoconf/.test(l)).map((l) => l.replace(/\.( \.)+/g, "").trim()).join(" ") + ". " : "") + (r.explain || "");
    await renderIp(W, page, asConfig);
    const m = $(".ipMsg", page);
    if (m) { m.className = `msg ipMsg on ${r.ok ? "ok" : "err"}`; m.textContent = text; }
  };
}

NS.plugIntern = async function () {
  const unpl = NS.state && NS.state.lab.unplugged.includes("intern");
  const r = await api("/api/lab/plug", { dev: "intern", plugged: unpl });
  if (unpl) {
    toast("Cable plugged in", "Intern-PC is asking for an IP address (DHCP). Watch the purple DHCP envelopes.", "ok");
    await tlPlay(r.steps, "Intern-PC: cable plugged in, DHCP starts");
    const ip = (r.lines || []).find((l) => l.includes("IPv4")) || "";
    toast("DHCP finished", ip ? `Intern-PC got ${ip.split(":").pop().trim()} from R1-CORE.` : r.explain, "ok");
  } else toast("Cable unplugged", "Intern-PC is disconnected.", "bad");
  if (WIN.intern) { refreshIpViews(WIN.intern); if ($('[data-p="phys"].on', WIN.intern.el)) renderPhysical(WIN.intern); }
};

/* ------------------------------------------------------------------ Web Browser app */
function buildBrowser(W, holder) {
  holder.innerHTML = `<div class="browser"><div class="bar"><span class="small">URL</span><input value="http://portal.campus.edu" aria-label="Address"><button class="run">Go</button></div>
    <div class="view"><div class="page-error"><h2>Type an address and press Go</h2><p>Try <code>portal.campus.edu</code> (the campus website) or <code>google.com</code>.</p></div></div>
    <div class="status">Ready</div></div>`;
  const go = async () => {
    const url = $("input", holder).value;
    $(".status", holder).textContent = "Looking up the name (DNS) ...";
    const r = await api("/api/lab/browse", { dev: W.id, url });
    $(".status", holder).textContent = "Connecting (TCP) ...";
    if (r.steps && r.steps.length) await tlPlay(r.steps, `${NS.nodes[W.id].label}: open ${url}`);
    $(".view", holder).innerHTML = pageHtml(r);
    $(".status", holder).textContent = r.ok && r.stats ? `Loaded ${r.stats.bytes.toLocaleString()} bytes from ${r.ip} in ${r.stats.ms} ms (throughput about ${r.stats.mbps} Mbps).` : (r.explain || "");
  };
  $("button", holder).onclick = go;
  $("input", holder).onkeydown = (e) => { if (e.key === "Enter") go(); };
  W.browse = (url) => { W.show("web"); $("input", holder).value = `http://${url}`; return go(); };
}

function pageHtml(r) {
  if (r.page === "portal") return `<div class="portal"><header><h1>Campus Portal</h1><p>Served by Web-Server 192.168.20.11 over HTTP</p></header>
    <div class="cols"><div><b>Timetable</b>Monday: Computer Networks lab, 10:00, Block C.</div><div><b>Results</b>CIE-3 marks will be published on Friday.</div><div><b>Notices</b>Guest Wi-Fi password changes every Monday.</div></div>
    <p class="portal-note">${esc(r.explain || "")}</p></div>`;
  if (r.page === "internet") return `<div class="search"><div class="logo">Search</div><p>You reached 8.8.8.8 on the Internet. Your private address was translated to 203.0.113.2 by FW-EDGE (PAT).</p></div>`;
  const msg = { ERR_CONNECTION_TIMED_OUT: "This site can't be reached", DNS_PROBE_FINISHED_NXDOMAIN: "This site can't be reached", ERR_INTERNET_DISCONNECTED: "No internet" }[r.error] || "Something went wrong";
  return `<div class="page-error"><h2>${msg}</h2><p>${esc(r.reason || r.explain || "")}</p><code>${esc(r.error || "")}</code></div>`;
}

/* ================================================================== guided lab */
const MISSIONS = [
  { id: "power", title: "Power on the campus", text: "Every PC, laptop and phone starts with no address and asks R1-CORE's DHCP server for one. Each address appears under its device the moment the DHCP Ack arrives.",
    topics: ["DHCP for every device", "Broadcast", "Address pools"], run: async () => {
      const old = TL.speed; TL.speed = 0.35;
      const r = await api("/api/lab/poweron", {});
      // every client starts with no address; each label fills in when its DHCP Ack arrives
      r.clients.forEach((c) => { NS.flashLabel(c, ""); NS.labelHold[c] = Infinity; });
      toast("Campus powering on", `${r.clients.length} devices are asking for addresses.`, "");
      await tlPlay(r.steps, "Power on: DHCP for every device");
      TL.speed = old;
      toast("Every device has an address", r.explain, "ok");
    } },
  { id: "same", title: "Talk to a neighbour", text: "Staff-PC1 pings Staff-PC2 in the same office. ARP finds the MAC address and the switch delivers the frame without any router.",
    topics: ["ARP", "Switching", "MAC learning", "Same subnet"], run: () => NS.runOn("staff1", "ping 192.168.10.22") },
  { id: "cable", title: "Use the wrong cable", text: "Staff-PC2 is plugged into STAFF-SW with a crossover cable. A PC and a switch are unlike devices, so they need a straight-through cable: the link stays down. Then the right cable goes in.",
    topics: ["Straight-through", "Crossover", "Like vs unlike devices", "Physical layer"], run: async () => {
      await api("/api/control", { action: "cable", a: "staff_sw", b: "staff2", cable: "crossover" }); await NS.refreshNow();
      toast("Crossover cable plugged in", "Staff-PC2 to STAFF-SW now uses a crossover cable. Both ends transmit on the same pins, so the link light stays red.", "bad");
      await NS.runOn("staff1", "ping 192.168.10.22");
      NS.openDevice("staff2", "phys"); await sleep(3500);
      await api("/api/control", { action: "cable", a: "staff_sw", b: "staff2", cable: "straight" }); await NS.refreshNow();
      if (WIN.staff2) renderPhysical(WIN.staff2);
      toast("Straight-through cable plugged in", "PC to switch = unlike devices = straight-through. The link comes up.", "ok");
      await sleep(1500);
      await NS.runOn("staff1", "ping 192.168.10.22");
    } },
  { id: "diff", title: "Reach another network", text: "Staff-PC1 pings the Web-Server. The packet goes to the default gateway, R1-CORE routes it to VLAN 20 and the TTL drops by one. Watch all four pings travel end to end.",
    topics: ["Default gateway", "Routing", "VLAN", "TTL"], run: () => NS.runOn("staff1", "ping 192.168.20.11") },
  { id: "dhcp", title: "Plug in the intern's PC", text: "A new PC joins the staff office with no address. Plug in its cable and watch DHCP: Discover, Offer, Request, Acknowledge.",
    topics: ["DHCP (DORA)", "Broadcast", "Lease"], run: async () => { if (NS.state.lab.unplugged.includes("intern")) await NS.plugIntern(); else { const W = NS.openDevice("intern", "term"); await runTyped(W, "ipconfig /renew"); } NS.openDevice("intern", "config"); } },
  { id: "web", title: "Open the campus website", text: "Guest-Phone opens portal.campus.edu: a DNS question over UDP, then a TCP three-way handshake, an HTTP GET and the page.",
    topics: ["DNS", "UDP", "TCP handshake", "HTTP"], run: () => { const W = NS.openDevice("g_phone", "web"); return W.browse("portal.campus.edu"); } },
  { id: "trace", title: "Trace the route to the Internet", text: "Finance-PC1 runs tracert to google.com. Every router on the way answers when the TTL runs out, and the firewall translates the address (NAT).",
    topics: ["Traceroute", "ICMP", "NAT / PAT", "Latency"], run: () => NS.runOn("fin1", "tracert google.com") },
  { id: "acl", title: "Guest tries to reach Finance", text: "Guest-Laptop pings Finance-PC1. R1-CORE checks its firewall list and line 60 drops the packet: guests are isolated.",
    topics: ["ACL", "First match", "Segmentation"], run: () => NS.runOn("g_laptop", "ping 192.168.40.21") },
  { id: "gw", title: "Break a computer's settings", text: "Give Staff-Laptop a wrong default gateway. It still reaches its own office, but nothing beyond it. Then fix it with DHCP.",
    topics: ["Subnet mask", "Gateway", "Troubleshooting"], run: async () => {
      const r = await api("/api/lab/config", { dev: "staff3", mode: "static", ip: "192.168.10.50", mask: "255.255.255.0", gw: "192.168.10.254", dns: "192.168.20.10" });
      if (r.steps && r.steps.length) await tlPlay(r.steps, "Staff-Laptop: static address with a wrong gateway");
      toast("Staff-Laptop misconfigured", r.explain, "bad");
      await NS.runOn("staff3", "ping 192.168.10.21");
      await NS.runOn("staff3", "ping 192.168.20.11");
      toast("Now fix it", "Open Config, choose DHCP and press Request address.", "");
      NS.openDevice("staff3", "config");
    } },
  { id: "nat", title: "A visitor from the Internet", text: "Internet-Users open the campus website. The firewall maps the public address 203.0.113.11 to the private Web-Server 192.168.20.11.",
    topics: ["Public vs private IP", "Static NAT"], run: () => { const W = NS.openDevice("inet_users", "web"); return W.browse("portal.campus.edu"); } },
  { id: "stp", title: "Unplug a core cable", text: "Cut the cable between CORE-SW and SERVER-SW. The server room goes dark until Spanning Tree turns on the backup cable (about 6 seconds).",
    topics: ["Redundancy", "Spanning Tree", "Link failure"], run: async () => {
      await api("/api/control", { action: "cut", a: "core_sw", b: "srv_sw", cut: true });
      toast("Core cable unplugged", "Spanning Tree is bringing up the backup link (listening, learning, forwarding).", "bad");
      await NS.runOn("staff1", "ping 192.168.20.11");
      await sleep(7000);
      await NS.runOn("staff1", "ping 192.168.20.11");
      toast("Backup link working", "Click the red cross on the cut cable to plug it back in.", "ok");
    } },
  { id: "attack", title: "Stop a SYN flood with the AI", text: "With the AI shield off, a hacker floods the website and visitors cannot open it. Turn the shield to Auto-block and the AI writes a firewall rule within seconds.",
    topics: ["DoS", "TCP SYN", "IDS / IPS", "Random Forest"], run: async () => {
      await api("/api/control", { action: "mode", value: "off" });
      await api("/api/control", { action: "attack", kind: "syn_flood" });
      toast("SYN flood launched, AI shield off", "Red capsules: hundreds of half-open TCP connections per second.", "bad");
      await sleep(4500);
      const W = NS.openDevice("inet_users", "web");
      await W.browse("portal.campus.edu");
      toast("The website is down for visitors", "Now set AI shield to Auto-block in the top bar. A message appears here when the AI has blocked the attacker and the website is back (about 10 seconds).", "bad");
      watchRecovery(W);
    } },
];

/* after the SYN flood experiment: tell the user the moment the AI's rule has brought the website back */
function watchRecovery(W) {
  const t0 = performance.now();
  let saidRule = false;
  const iv = setInterval(() => {
    const st = NS.state;
    if (!st || performance.now() - t0 > 180000 || !st.attacks.length) return clearInterval(iv);
    if (st.summary.ai_rules > 0 && !saidRule) { saidRule = true; toast("The AI blocked the attacker", "A deny rule for the hacker's address is now at the top of R1-CORE's ACL. The server is clearing its queue of half-open connections ...", "ok"); }
    if (st.summary.ai_rules > 0 && st.net.backlog < 200 && st.kpis.web_health >= 95) {
      clearInterval(iv);
      toast("The website is back", "Press Go in Internet-Users' browser: the Campus Portal loads again.", "ok");
      const go = W && W.el && W.el.querySelector(".browser .bar button");
      if (go) { go.classList.add("pulse"); setTimeout(() => go.classList.remove("pulse"), 6000); }
    }
  }, 700);
}

function doneSet() { try { return new Set(JSON.parse(localStorage.getItem("ns_done") || "[]")); } catch (e) { return new Set(); } }
function markDone(id) { const s = doneSet(); s.add(id); try { localStorage.setItem("ns_done", JSON.stringify([...s])); } catch (e) { /* storage off */ } renderLab(); }

function renderLab() {
  const done = doneSet();
  $("#tab-lab").innerHTML = `
    <h2>Explore the network</h2>
    <p class="lead">Each experiment runs real commands on a device and moves every packet across the map. Run them in order the first time, or click any device and type your own commands.</p>
    ${MISSIONS.map((m, i) => `<div class="mission ${done.has(m.id) ? "done" : ""}"><span class="n">${done.has(m.id) ? "&#10003;" : i + 1}</span>
      <div><h4>${esc(m.title)}</h4><p>${esc(m.text)}</p></div><button class="run" data-m="${m.id}">Run</button>
      <div class="topics">${m.topics.map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</div></div>`).join("")}
    <h3>Addresses on this network</h3>
    <table class="compare"><tr><th>Network</th><th>Subnet</th><th>Gateway</th></tr>
      <tr><td>Staff office (VLAN 10)</td><td>192.168.10.0/24</td><td>192.168.10.1</td></tr>
      <tr><td>Server room (VLAN 20)</td><td>192.168.20.0/24</td><td>192.168.20.1</td></tr>
      <tr><td>Guest Wi-Fi (VLAN 30)</td><td>192.168.30.0/24</td><td>192.168.30.1</td></tr>
      <tr><td>Finance office (VLAN 40)</td><td>192.168.40.0/24</td><td>192.168.40.1</td></tr>
      <tr><td>Campus website (public)</td><td>203.0.113.11</td><td>static NAT</td></tr></table>`;
  $$("[data-m]").forEach((b) => b.onclick = () => runMission(b.dataset.m));
}

/* one experiment at a time; when it ends the dock offers the next one, so the Lab list is never needed mid-demo */
let missionBusy = false;
async function runMission(id) {
  if (missionBusy) return;
  const i = MISSIONS.findIndex((x) => x.id === id), m = MISSIONS[i];
  missionBusy = true; NS.closeWindows(); setNext(null);
  $$("[data-m]").forEach((x) => (x.disabled = true));
  try { await m.run(); markDone(m.id); }
  finally {
    missionBusy = false;
    $$("[data-m]").forEach((x) => (x.disabled = false));
    setNext(MISSIONS[i + 1] || null);
  }
}
function setNext(m) {
  const btn = $("#dockNext");
  btn.hidden = !m;
  if (m) { btn.textContent = `Next: ${m.title}`; btn.onclick = () => runMission(m.id); }
}

NS.closeWindows = () => { Object.values(WIN).forEach((W) => W.el.remove()); for (const k of Object.keys(WIN)) delete WIN[k]; DOCK.active = null; DOCK.min = false; dockRender(); };

/* ================================================================== wiring */
NS.onReset = () => { NS.closeWindows(); tlLoad([], "Fresh network. Run an experiment from the Lab."); };
window.addEventListener("DOMContentLoaded", () => {
  renderLab();
  $("#tlPlay").onclick = () => {
    if (TL.playing) tlPause();
    else if (TL.steps.length) {
      TL.playing = true; $("#tlPlay").innerHTML = "&#10074;&#10074;";
      if (TL.i >= TL.steps.length - 1) tlPlay(TL.steps, $("#tlCaption").textContent);
    }
  };
  $("#tlNext").onclick = () => { tlPause(); tlShow(TL.i + 1, true); };
  $("#tlPrev").onclick = () => { tlPause(); tlShow(TL.i - 1, true); };
  $("#tlToggle").onclick = () => $("#timeline").classList.toggle("collapsed");
  $$("#speedSeg button").forEach((b) => b.onclick = () => { TL.speed = +b.dataset.speed; $$("#speedSeg button").forEach((x) => x.classList.toggle("on", x === b)); });
  $('#speedSeg button[data-speed="1"]').classList.add("on");
  $("#dockMin").onclick = () => { DOCK.min = !DOCK.min; dockRender(); };
  $("#dockClose").onclick = () => NS.closeWindows();
});
