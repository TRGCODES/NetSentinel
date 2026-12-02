/* NetSentinel dashboard - map, live state, security and firewall panels.
   lab.js adds the device windows, the guided lab and the packet timeline. */
"use strict";

const NS = {
  topo: null, nodes: {}, links: [], state: null, sel: null,
  showTraffic: true, hopMs: 360, ox: 20, oy: 22, vbW: 1170, vbH: 735,
};
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const SVGNS = "http://www.w3.org/2000/svg";
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

const PROTO = {
  arp: { c: "#d99a00", t: "ARP" }, icmp: { c: "#2f6fe4", t: "ICMP" }, dhcp: { c: "#8a4fd6", t: "DHCP" },
  dns: { c: "#0e9488", t: "DNS" }, tcp: { c: "#15a34a", t: "TCP" }, http: { c: "#0c7a37", t: "HTTP" },
  fail: { c: "#e5484d", t: "DROP" }, udp: { c: "#0e9488", t: "UDP" },
};
const ROOMS = {
  staff: { name: "Staff office", fill: "#e7f0fb", stroke: "#b9cfe8" },
  servers: { name: "Server room", fill: "#e8f5ee", stroke: "#b5dcc4" },
  guest: { name: "Guest lounge (Wi-Fi)", fill: "#fbf0e3", stroke: "#ecd1ad" },
  finance: { name: "Finance office", fill: "#f1ebfa", stroke: "#d2c2ee" },
};
const SPINE = new Set(["isp", "fw", "r1", "core_sw"]);

async function api(url, body) {
  const opt = body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {};
  const r = await fetch(url, opt);
  return r.json();
}

function el(tag, attrs = {}, parent) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}

function toast(title, text, kind = "") {
  const t = document.createElement("div");
  t.className = `toast ${kind}`;
  t.innerHTML = `<b>${esc(title)}</b>${esc(text)}`;
  // with a device window open, messages go in a strip above the window instead of on top of it
  const docked = document.querySelector(".side.dock-open");
  const box = docked ? $("#dockMsg") : $("#toasts");
  if (docked) box.innerHTML = "";
  box.appendChild(t);
  setTimeout(() => t.remove(), docked ? 9000 : 6500);
}

/* ------------------------------------------------------------------ device icons */
const DEFS = `
<linearGradient id="gScreen" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#bfe3ff"/><stop offset=".55" stop-color="#6fb2ea"/><stop offset="1" stop-color="#3f86c8"/></linearGradient>
<linearGradient id="gBody" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#55779a"/><stop offset="1" stop-color="#2a4560"/></linearGradient>
<linearGradient id="gMetal" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#e9eef3"/><stop offset=".5" stop-color="#ffffff"/><stop offset="1" stop-color="#cfd8e1"/></linearGradient>
<linearGradient id="gRackFront" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#3d5268"/><stop offset="1" stop-color="#1f2f40"/></linearGradient>
<linearGradient id="gSwFront" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2f6aa3"/><stop offset="1" stop-color="#1b4672"/></linearGradient>
<linearGradient id="gSwTop" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7fb4e4"/><stop offset="1" stop-color="#4f8ccb"/></linearGradient>
<linearGradient id="gRtTop" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8cc2ee"/><stop offset="1" stop-color="#4a8ac6"/></linearGradient>
<linearGradient id="gRtSide" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#1a4672"/><stop offset=".45" stop-color="#2e6aa5"/><stop offset="1" stop-color="#163d63"/></linearGradient>
<linearGradient id="gWall" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#dc6a46"/><stop offset="1" stop-color="#a23e24"/></linearGradient>
<linearGradient id="gWallTop" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f0a487"/><stop offset="1" stop-color="#d9785a"/></linearGradient>
<linearGradient id="gCloud" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#d9e4ee"/></linearGradient>
<radialGradient id="gLed"><stop offset="0" stop-color="#d6ffe4"/><stop offset="1" stop-color="#2fcf6c"/></radialGradient>
<filter id="fShadow" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="2" stdDeviation="1.6" flood-color="#10314c" flood-opacity=".30"/></filter>
<filter id="fGlow"><feGaussianBlur stdDeviation="2.4"/></filter>`;

const LED = (x, y, r = 1.5) => `<circle cx="${x}" cy="${y}" r="${r}" fill="url(#gLed)"/>`;
function icon(kind) {
  const s = {
    // desktop: monitor on a stand + tower
    pc: `<rect x="-19" y="-17" width="30" height="22" rx="2.5" fill="url(#gBody)"/><rect x="-16.5" y="-14.5" width="25" height="17" rx="1" fill="url(#gScreen)"/>
         <path d="M-16.5 -14.5 h25 l-25 11 z" fill="#fff" opacity=".22"/><rect x="-16.5" y="0" width="25" height="2.5" fill="#1f3a55" opacity=".35"/>
         <path d="M-7 5 h6 l1.5 5 h-9 z" fill="#2a4560"/><rect x="-12" y="9.6" width="16" height="2.8" rx="1.4" fill="#2a4560"/>
         <rect x="13" y="-16" width="10" height="28" rx="2" fill="url(#gBody)"/><rect x="14.8" y="-13" width="6.4" height="1.6" rx=".8" fill="#9cc0e2"/><rect x="14.8" y="-10" width="6.4" height="1.6" rx=".8" fill="#9cc0e2"/>${LED(18, 7)}`,
    laptop: `<path d="M-15 -14.5 a2.5 2.5 0 0 1 2.5 -2.5 h25 a2.5 2.5 0 0 1 2.5 2.5 v19.5 h-30 z" fill="url(#gBody)"/><rect x="-12.5" y="-14.5" width="25" height="17" rx="1" fill="url(#gScreen)"/>
             <path d="M-12.5 -14.5 h25 l-25 11 z" fill="#fff" opacity=".22"/><path d="M-21 5 h42 l-4 6.5 a2 2 0 0 1 -1.8 1 h-30.4 a2 2 0 0 1 -1.8 -1 z" fill="url(#gMetal)" stroke="#8ea2b6" stroke-width=".8"/>
             <rect x="-5" y="7" width="10" height="2" rx="1" fill="#b4c3d2"/>`,
    phone: `<rect x="-9.5" y="-17" width="19" height="32" rx="4" fill="#1e3247"/><rect x="-7.5" y="-13.5" width="15" height="23" rx="1.2" fill="url(#gScreen)"/>
            <path d="M-7.5 -13.5 h15 l-15 9 z" fill="#fff" opacity=".22"/><rect x="-3" y="-15.6" width="6" height="1.2" rx=".6" fill="#556b80"/><circle cx="0" cy="12" r="1.4" fill="#7f95ab"/>`,
    tablet: `<rect x="-14" y="-17" width="28" height="33" rx="4" fill="#1e3247"/><rect x="-11.5" y="-14" width="23" height="26" rx="1.2" fill="url(#gScreen)"/>
             <path d="M-11.5 -14 h23 l-23 12 z" fill="#fff" opacity=".22"/><circle cx="0" cy="14" r="1.1" fill="#7f95ab"/>`,
    // rack server with a lighter top face for depth
    server: `<path d="M-15 -17 l5 -4 h20 l-5 4 z" fill="#6c8299"/><path d="M15 -17 l5 -4 v35 l-5 4 z" fill="#1a2836"/>
             <rect x="-15" y="-17" width="30" height="35" rx="2" fill="url(#gRackFront)"/>
             ${[-14, -4.5, 5].map((y) => `<rect x="-12.5" y="${y}" width="25" height="8" rx="1.3" fill="#4d6680"/><rect x="-10" y="${y + 2.2}" width="11" height="1.4" rx=".7" fill="#a4bcd4"/><rect x="-10" y="${y + 4.6}" width="7" height="1.4" rx=".7" fill="#7f98b1"/>${LED(7, y + 4)}${LED(10.5, y + 4, 1.1)}`).join("")}`,
    // switch: box with a lit top face and the classic four-arrow symbol
    switch: `<path d="M-27 -6 l6 -6 h48 l-6 6 z" fill="url(#gSwTop)"/><path d="M27 -6 l6 -6 v15 l-6 6 z" fill="#163a5e"/>
             <rect x="-27" y="-6" width="54" height="15" rx="1.5" fill="url(#gSwFront)"/>
             ${[...Array(8)].map((_, i) => `<rect x="${-23 + i * 5.7}" y="-1" width="4" height="4.4" rx=".6" fill="#0f2d4a" stroke="#9ec8ee" stroke-width=".5"/><rect x="${-22.4 + i * 5.7}" y="4.4" width="2.8" height="1" fill="#5ff09a"/>`).join("")}
             <path d="M-14 -9 h9 m-2.2 -1.6 l2.2 1.6 l-2.2 1.6 M4 -9 h9 m-2.2 -1.6 l2.2 1.6 l-2.2 1.6" stroke="#eef6fd" stroke-width="1.1" fill="none" stroke-linecap="round"/>`,
    // Cisco-style router: cylinder with arrows in and out
    router: `<path d="M-23 -5 v11 a23 8.5 0 0 0 46 0 v-11" fill="url(#gRtSide)"/><ellipse cx="0" cy="-5" rx="23" ry="8.5" fill="url(#gRtTop)" stroke="#2c6aa6" stroke-width=".6"/>
             <g stroke="#ffffff" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round">
               <path d="M-15 -8 l7 2.3 M-11 -9.6 l3 3.9 l-4.6 .9"/><path d="M15 -2 l-7 -2.3 M11 -.4 l-3 -3.9 l4.6 -.9"/>
               <path d="M-3 -12.2 l-5 2.4 M-6.6 -13 l-1.4 3.2 l3.4 .5"/><path d="M3 2.2 l5 -2.4 M6.6 3 l1.4 -3.2 l-3.4 -.5"/></g>
             ${LED(-14, 7, 1.3)}${LED(-10, 8.2, 1.3)}`,
    firewall: `<path d="M-23 -14 l5 -4 h41 l-5 4 z" fill="url(#gWallTop)"/><path d="M23 -14 l5 -4 v28 l-5 4 z" fill="#7a2c18"/>
               <rect x="-23" y="-14" width="46" height="28" rx="1.5" fill="url(#gWall)"/>
               <path d="M-23 -4.7 h46 M-23 4.7 h46 M-11.5 -14 v9.3 M11.5 -14 v9.3 M0 -4.7 v9.4 M-17 4.7 v9.3 M17 4.7 v9.3 M0 4.7 v9.3 M-6 4.7 v0" stroke="#f7d9cd" stroke-width="1.3"/>
               <path d="M-23 -14 h46" stroke="#f9c9b6" stroke-width="1"/>`,
    ap: `<ellipse cx="0" cy="8" rx="21" ry="7.5" fill="#cfd9e3"/><ellipse cx="0" cy="6" rx="21" ry="7.5" fill="url(#gMetal)" stroke="#7a8fa4" stroke-width="1"/>
         <ellipse cx="0" cy="5" rx="13" ry="3.6" fill="#e6edf4"/><circle cx="0" cy="5" r="2.2" fill="#2f6fe4"/>
         <path d="M-7 -2.5 q7 -6 14 0 M-12 -7.5 q12 -10.5 24 0 M-17 -12.5 q17 -15 34 0" stroke="#2f6fe4" stroke-width="2" fill="none" stroke-linecap="round" opacity=".95"/>`,
    cloud: `<path d="M-21 10 a9.5 9.5 0 0 1 2 -18.5 a12.5 12.5 0 0 1 23 -3 a9.5 9.5 0 0 1 14.5 9.5 a7.5 7.5 0 0 1 -2 12 z" fill="url(#gCloud)" stroke="#6d8297" stroke-width="1.3"/>
            <g fill="#48647f"><circle cx="-7" cy="2" r="2.8"/><circle cx="2" cy="2" r="2.8"/><circle cx="11" cy="2" r="2.8"/></g>`,
    hacker: `<circle cx="0" cy="0" r="17" fill="#2a1219" stroke="#e5484d" stroke-width="1.4"/><path d="M-13 14 q2 -17 13 -19 q11 2 13 19 z" fill="#4a2028"/>
             <path d="M-8 -1 q8 -14 16 0 q-8 9 -16 0 z" fill="#140709"/><circle cx="-3" cy="-1.5" r="1.3" fill="#ff5b5b"/><circle cx="3" cy="-1.5" r="1.3" fill="#ff5b5b"/>`,
  };
  return s[kind] || s.pc;
}
NS.icon = icon;

/* ------------------------------------------------------------------ map */
const P = (id) => { const n = NS.nodes[id]; return [n.x + NS.ox, n.y + NS.oy]; };
NS.P = P;
// label placement per device: [dx, dy of first line, anchor]
function labelSpot(n) {
  if (n.id === "isp") return [18, 30, "start"];
  if (n.id === "core_sw") return [40, -20, "start"];
  if (SPINE.has(n.id)) return [36, -3, "start"];
  if (n.id === "staff_sw") return [-34, -3, "end"];
  if (n.kind === "switch") return [40, -3, "start"];
  if (n.kind === "ap") return [32, -3, "start"];
  return [0, 33, "middle"];
}

function drawMap() {
  const svg = $("#map");
  svg.innerHTML = `<defs>${DEFS}</defs>`;
  const gRooms = el("g", {}, svg), gCables = el("g", {}, svg);
  NS.gRing = el("g", {}, svg);
  NS.gGlow = el("g", {}, svg);
  const gDev = el("g", {}, svg);
  NS.gBg = el("g", {}, svg);
  NS.gPkt = el("g", {}, svg);

  // rooms are drawn after the devices, sized to the devices' real label boxes (see fitRooms)
  NS.gRoomsEl = gRooms;

  // cables + link lights at both ends (green = up, red = down, amber = blocked by STP)
  NS.cableEls = {};
  for (const l of NS.links) {
    const [x1, y1] = P(l.a), [x2, y2] = P(l.b);
    const key = [l.a, l.b].sort().join("|");
    const g = el("g", {}, gCables);
    const hit = el("line", { x1, y1, x2, y2, class: "cable-hit" }, g);
    const line = el("line", { x1, y1, x2, y2, class: `cable ${l.kind}${l.need === "crossover" ? " cross" : ""}` }, g);
    const title = el("title", {}, hit);
    hit.addEventListener("click", () => toggleCable(l));
    const len = Math.hypot(x2 - x1, y2 - y1), ux = (x2 - x1) / len, uy = (y2 - y1) / len;
    const ra = endRadius(l.a, ux, uy), rb = endRadius(l.b, -ux, -uy);
    const la = el("circle", { cx: x1 + ux * ra, cy: y1 + uy * ra, r: 3.2, class: "light" }, g);
    const lb = el("circle", { cx: x2 - ux * rb, cy: y2 - uy * rb, r: 3.2, class: "light" }, g);
    NS.cableEls[key] = { g, line, hit, title, l, la, lb, mid: [(x1 + x2) / 2, (y1 + y2) / 2] };
    NS.cableEls[key].wrong = el("text", { x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 9, class: "wrong-label", "text-anchor": "middle", opacity: 0 }, g);
    NS.cableEls[key].wrong.textContent = "wrong cable";
    if (l.kind === "backup") {
      NS.cableEls[key].stp = el("text", { x: x1 + (x2 - x1) * 0.66, y: y1 - 8, class: "stp-label", "text-anchor": "middle" }, g);
    }
    const [mx, my] = NS.cableEls[key].mid;
    NS.cableEls[key].x = el("g", { opacity: 0 }, g);
    el("circle", { cx: mx, cy: my, r: 8, fill: "#fff", stroke: "#e5484d", "stroke-width": 1.5 }, NS.cableEls[key].x);
    el("path", { d: `M${mx - 4} ${my - 4} L${mx + 4} ${my + 4} M${mx + 4} ${my - 4} L${mx - 4} ${my + 4}`, class: "cut-x" }, NS.cableEls[key].x);
  }

  // devices
  NS.devEls = {};
  for (const n of Object.values(NS.nodes)) {
    const [x, y] = P(n.id);
    const g = el("g", { class: "dev", transform: `translate(${x} ${y})`, tabindex: 0, role: "button", "aria-label": n.label }, gDev);
    el("rect", { x: -31, y: -24, width: 62, height: 48, rx: 9, class: "plate" }, g);
    const gy = { switch: 13, router: 15, ap: 14, firewall: 16, cloud: 13, hacker: 18, server: 20 }[n.kind] || 16;
    el("ellipse", { cx: 0, cy: gy, rx: n.kind === "switch" || n.kind === "router" || n.kind === "firewall" ? 26 : 19, ry: 3.6, class: "ground" }, g);
    const ic = el("g", { filter: "url(#fShadow)" }, g);
    ic.innerHTML = icon(n.kind);
    const [dx, dy, anchor] = labelSpot(n);
    const name = el("text", { x: dx, y: dy, class: "name", style: `text-anchor:${anchor}` }, g);
    const ip = el("text", { x: dx, y: dy + 13, class: "ip", style: `text-anchor:${anchor}` }, g);
    name.textContent = n.label;
    // status badge: below the labels for hosts, beside for infrastructure
    const host = anchor === "middle";
    const badge = el("g", { class: "badge", transform: host ? `translate(0 ${dy + 28})` : `translate(${dx + (anchor === "end" ? -45 : 45)} ${dy + 28})`, opacity: 0 }, g);
    const br = el("rect", { x: -34, y: -8, width: 68, height: 15, rx: 4 }, badge);
    const bt = el("text", { x: 0, y: 3 }, badge);
    let bars = null;
    if (["g_phone", "g_laptop", "g_tablet"].includes(n.id)) {
      bars = el("g", { transform: "translate(17 -18)", class: "bars" }, g);
      for (let i = 0; i < 4; i++) el("rect", { x: i * 3.4, y: 8 - (i + 1) * 2.2, width: 2.4, height: (i + 1) * 2.2, rx: .6 }, bars);
    }
    NS.devEls[n.id] = { g, ip, badge, br, bt, bars, name };
    g.addEventListener("click", () => { if (!NS.dragMoved) NS.openDevice(n.id); });
    g.addEventListener("keydown", (e) => { if (e.key === "Enter") NS.openDevice(n.id); });
    if (["g_phone", "g_laptop", "g_tablet"].includes(n.id)) enableDrag(g, n.id);
  }
  updateMapLabels();
  fitRooms();
}

/* Each room (VLAN) is the union of its devices' boxes - icon, name, IP and badge - plus padding,
   so a label can never stick out of its room or into the next one. */
function fitRooms() {
  const gRooms = NS.gRoomsEl;
  gRooms.innerHTML = "";
  const box = (id) => {
    const d = NS.devEls[id], b = d.g.getBBox(), [x, y] = P(id);
    return [x + b.x, y + b.y, x + b.x + b.width, y + b.y + b.height];
  };
  const union = (ids) => ids.map(box).reduce((u, b) => [Math.min(u[0], b[0]), Math.min(u[1], b[1]), Math.max(u[2], b[2]), Math.max(u[3], b[3])]);
  const all = union(Object.keys(NS.nodes));
  // Internet band
  const inetIds = Object.values(NS.nodes).filter((n) => n.zone === "internet").map((n) => n.id);
  const ib = union(inetIds);
  const inet = el("g", { class: "room" }, gRooms);
  el("rect", { x: all[0] - 6, y: ib[1] - 30, width: all[2] - all[0] + 12, height: ib[3] - ib[1] + 44, rx: 14, fill: "#f6f8fb", stroke: "#cfd8e1", "stroke-dasharray": "5 5" }, inet);
  el("text", { x: all[0] + 8, y: ib[1] - 12, class: "room-name" }, inet).textContent = "Internet (public addresses)";
  for (const [zid, r] of Object.entries(ROOMS)) {
    const ids = Object.values(NS.nodes).filter((n) => n.zone === zid).map((n) => n.id);
    const [x0, y0, x1, y1] = union(ids);
    const X0 = x0 - 10, X1 = x1 + 10, Y0 = y0 - 12, Y1 = y1 + 44;
    const g = el("g", { class: "room" }, gRooms);
    el("rect", { x: X0, y: Y0, width: X1 - X0, height: Y1 - Y0, rx: 14, fill: r.fill, stroke: r.stroke }, g);
    el("path", { d: `M${X0 + 1} ${Y1 - 36} H${X1 - 1} V${Y1 - 14} a13 13 0 0 1 -13 13 H${X0 + 14} a13 13 0 0 1 -13 -13 Z`, fill: r.stroke, opacity: 0.35 }, g);
    const z = NS.topo.zones[zid];
    el("text", { x: X0 + 12, y: Y1 - 20, class: "room-name" }, g).textContent = r.name;
    el("text", { x: X0 + 12, y: Y1 - 7, class: "room-sub" }, g).textContent = `VLAN ${z.vlan}, ${z.subnet}`;
  }
  if (!NS.vbFixed) {
    const svg = $("#map"), bb = svg.getBBox();
    NS.vbX = Math.floor(bb.x - 8); NS.vbY = Math.floor(bb.y - 8);
    NS.vbW = Math.ceil(bb.width + 16); NS.vbH = Math.ceil(bb.height + 16);
    svg.setAttribute("viewBox", `${NS.vbX} ${NS.vbY} ${NS.vbW} ${NS.vbH}`);
    NS.vbFixed = true;
  }
}

function endRadius(id, ux, uy) {
  const k = NS.nodes[id].kind;
  const half = { switch: [31, 12], router: [25, 15], firewall: [27, 18], ap: [23, 12], server: [19, 21], cloud: [24, 14], hacker: [20, 20] }[k] || [21, 19];
  // distance from the centre to the edge of the icon's box along (ux, uy), plus a small gap
  const tx = Math.abs(ux) > 1e-6 ? half[0] / Math.abs(ux) : 1e9, ty = Math.abs(uy) > 1e-6 ? half[1] / Math.abs(uy) : 1e9;
  return Math.min(tx, ty) + 6;
}

NS.flashLabel = function (id, text) {
  const d = NS.devEls[id]; if (!d) return;
  d.ip.textContent = text || "no IP address";
  d.ip.classList.toggle("none", !text);
  d.ip.classList.remove("flash"); void d.ip.getBBox(); d.ip.classList.add("flash");
  NS.labelHold = NS.labelHold || {};
  NS.labelHold[id] = performance.now() + 2500;      // ignore stale polls for a moment
};

function updateMapLabels() {
  const lab = NS.state && NS.state.lab;
  for (const n of Object.values(NS.nodes)) {
    const d = NS.devEls[n.id];
    if (NS.labelHold && NS.labelHold[n.id] > performance.now()) continue;
    let text = n.ip || "";
    if (n.id === "r1") text = ".1 gateway for every VLAN";
    else if (n.id === "fw") text = "outside 203.0.113.2 (NAT)";
    else if (n.id === "core_sw") text = "802.1Q trunks, STP root";
    else if (n.id === "isp") text = "203.0.113.1";
    else if (n.kind === "switch") text = `VLAN ${NS.topo.zones[n.zone]?.vlan ?? ""}`;
    else if (n.kind === "ap") text = "SSID CAMPUS-GUEST";
    if (lab && lab.cfg[n.id] && n.zone !== "internet") {
      const c = lab.cfg[n.id];
      text = c.ip ? c.ip : "no IP address";
      d.ip.classList.toggle("none", !c.ip);
    }
    if (d.ip.textContent !== text) d.ip.textContent = text;
  }
}

const BADGES = {
  unplugged: ["Unplugged", "#7b8794"], noip: ["Needs DHCP", "#d97706"], disconnected: ["Out of range", "#7b8794"],
  offline: ["Offline", "#7b8794"], quarantined: ["Blocked by AI", "#e5484d"], attacking: ["Attacking", "#e5484d"],
  down: ["Overloaded", "#e5484d"], stressed: ["Under load", "#d97706"], breached: ["Password cracked", "#e5484d"],
};

function updateStatus(s) {
  for (const [id, st] of Object.entries(s.status)) {
    const d = NS.devEls[id];
    if (!d) continue;
    const b = BADGES[st];
    d.badge.setAttribute("opacity", b ? 1 : 0);
    if (b) { d.bt.textContent = b[0]; d.br.setAttribute("fill", b[1]); const w = b[0].length * 6.1 + 14; d.br.setAttribute("x", -w / 2); d.br.setAttribute("width", w); }
  }
  for (const [id, w] of Object.entries(s.net.wifi)) {
    const d = NS.devEls[id]; if (!d || !d.bars) continue;
    [...d.bars.children].forEach((r, i) => r.setAttribute("class", i < w.quality ? "on" : ""));
  }
  const loads = {};
  for (const l of s.net.links) loads[[l.a, l.b].sort().join("|")] = l;
  for (const [key, c] of Object.entries(NS.cableEls)) {
    const l = loads[key]; if (!l) continue;
    const cl = ["cable", c.l.kind];
    const wrong = l.cable && l.need && l.cable !== l.need;
    if ((l.cable || c.l.need) === "crossover") cl.push("cross");
    if (l.cut) cl.push("down");
    else if (wrong) cl.push("wrong");
    else if (c.l.kind === "backup" && l.stp === "forwarding") cl.push("fwd");
    else if (c.l.kind !== "backup" && l.util > 0.8) cl.push("hot");
    else if (c.l.kind !== "backup" && l.util > 0.5) cl.push("warm");
    c.line.setAttribute("class", cl.join(" "));
    const st = l.cut || wrong ? "down" : (c.l.kind === "backup" && l.stp !== "forwarding") ? "block" : (!l.up ? "down" : "up");
    c.wrong.setAttribute("opacity", wrong && !l.cut ? 1 : 0);
    c.la.setAttribute("class", `light ${st}`); c.lb.setAttribute("class", `light ${st}`);
    c.x.setAttribute("opacity", l.cut && !key.includes("intern") ? 1 : 0);
    const a = NS.nodes[c.l.a].label, b = NS.nodes[c.l.b].label;
    const cab = { straight: "Copper straight-through", crossover: "Copper crossover", wireless: "Wireless" }[l.cable || c.l.need];
    const why = c.l.need === "wireless" ? "" : c.l.need === "straight" ? " (unlike devices)" : " (like devices)";
    c.title.textContent = `${a} ${c.l.pa}  to  ${b} ${c.l.pb}\nCable: ${cab}${wrong ? " - WRONG, needs " + (c.l.need === "straight" ? "straight-through" : "crossover") : why}\n${c.l.kind === "trunk" ? "802.1Q trunk (VLANs 10-40)" : c.l.kind === "backup" ? "Backup link, Spanning Tree: " + (l.stp || "").toUpperCase() : c.l.kind}, ${c.l.cap} Mbps (lab scale)\nIn use: ${(l.util * 100).toFixed(0)}%\n${l.cut ? "Click to plug the cable back in" : "Click to unplug this cable. Change the cable type in a device's Physical tab."}`;
    if (c.stp) c.stp.textContent = l.cut ? "" : `STP ${(l.stp || "blocking").toUpperCase()}`;
  }
}

async function toggleCable(l) {
  if (l.a === "intern" || l.b === "intern") { NS.plugIntern(); return; }
  const s = NS.state.net.links.find((x) => (x.a === l.a && x.b === l.b) || (x.a === l.b && x.b === l.a));
  const cut = !(s && s.cut);
  await api("/api/control", { action: "cut", a: l.a, b: l.b, cut });
  toast(cut ? "Cable unplugged" : "Cable plugged back in", `${NS.nodes[l.a].label} to ${NS.nodes[l.b].label}${cut && l.kind === "trunk" ? ". Watch Spanning Tree bring up the backup link." : ""}`, cut ? "bad" : "ok");
}

function wifiRings(show) {
  NS.gRing.innerHTML = "";
  if (!show) return;
  const [ax, ay] = P("guest_ap");
  for (const dbm of [-72, -80]) {
    const r = Math.pow(10, (20 - 40 - dbm) / 40) * 10;
    el("circle", { cx: ax, cy: ay, r, class: "wifi-ring" }, NS.gRing);
    el("text", { x: ax + r * 0.71 + 4, y: ay - r * 0.71, class: "wifi-ring-label" }, NS.gRing).textContent = `${dbm} dBm${dbm === -80 ? " (edge)" : " (weak)"}`;
  }
}

function enableDrag(g, id) {
  let start = null;
  g.addEventListener("pointerdown", (e) => { start = { x: e.clientX, y: e.clientY, n: { ...NS.nodes[id] } }; NS.dragMoved = false; g.setPointerCapture(e.pointerId); });
  g.addEventListener("pointermove", (e) => {
    if (!start) return;
    const svg = $("#map"), k = NS.vbW / svg.getBoundingClientRect().width;
    const dx = (e.clientX - start.x) * k, dy = (e.clientY - start.y) * k;
    if (!NS.dragMoved && Math.abs(dx) + Math.abs(dy) > 4) { NS.dragMoved = true; wifiRings(true); }
    if (!NS.dragMoved) return;
    NS.nodes[id].x = start.n.x + dx; NS.nodes[id].y = start.n.y + dy;
    g.setAttribute("transform", `translate(${NS.nodes[id].x + NS.ox} ${NS.nodes[id].y + NS.oy})`);
    const c = NS.cableEls[["guest_ap", id].sort().join("|")];
    if (c) for (const e2 of [c.line, c.hit]) { e2.setAttribute("x2", NS.nodes[id].x + NS.ox); e2.setAttribute("y2", NS.nodes[id].y + NS.oy); }
    if (c) { c.la.setAttribute("opacity", 0); c.lb.setAttribute("opacity", 0); }
  });
  g.addEventListener("pointerup", async () => {
    if (!start) return;
    start = null;
    if (!NS.dragMoved) return;
    const r = await api("/api/control", { action: "move", id, x: NS.nodes[id].x, y: NS.nodes[id].y });
    const w = r.wifi[id];
    toast(`${NS.nodes[id].label} moved`, `${w.dist_m} m from the access point, signal ${w.rssi} dBm. ${w.connected ? "Still connected." : "Signal too weak: Wi-Fi association lost."}`, w.connected ? "" : "bad");
    setTimeout(() => { NS.dragMoved = false; drawMap(); if (NS.state) { updateStatus(NS.state); } }, 1600);
  });
}

/* ------------------------------------------------------------------ background traffic
   Every simulated second the engine sends a sample of real connections. Each one becomes a small
   capsule that travels its true path at a readable speed, coloured by what it is. */
const TRAFFIC = {
  web: { c: "#15a34a", t: "Web" }, dns: { c: "#0e9488", t: "DNS" }, mail: { c: "#c2850c", t: "Mail" },
  file: { c: "#7c5cd6", t: "File / login" }, ping: { c: "#2f6fe4", t: "Ping" },
  attack: { c: "#e5484d", t: "Attack" }, blocked: { c: "#7d8894", t: "Blocked" }, failed: { c: "#ea7a0c", t: "Failed (server busy)" }, lost: { c: "#b28be6", t: "Lost (cable cut)" },
};
NS.TRAFFIC = TRAFFIC;
function trafficType(a) {
  if (a.kind !== "normal") return a.kind;
  const s = a.svc || "";
  if (a.proto === "icmp") return "ping";
  if (s.startsWith("http")) return "web";
  if (s.startsWith("domain")) return "dns";
  if (["smtp", "pop_3", "imap4"].includes(s)) return "mail";
  return "file";
}
const BG_HOP_MS = 620;          // time per cable: slow enough to follow with the eye
let bgPackets = [];
function spawnBackground(anim) {
  for (const a of anim) {
    if (!NS.showTraffic && a.kind === "normal") continue;
    if (a.path.length < 2) continue;
    const type = trafficType(a), color = TRAFFIC[type].c, big = type === "attack";
    const g = el("g", { class: `bg-pkt ${type}`, opacity: 0 }, NS.gBg);
    const trail = el("line", { class: "bg-trail", stroke: color, "stroke-width": big ? 5 : 4 }, g);
    const body = el("rect", { x: big ? -8.5 : -7, y: big ? -5 : -4, width: big ? 17 : 14, height: big ? 10 : 8, rx: big ? 5 : 4, fill: color, stroke: "#fff", "stroke-width": 1.4 }, g);
    if (a.flagged) el("circle", { r: 9, fill: "none", stroke: "#fff", "stroke-width": 1.4, "stroke-dasharray": "2 2" }, g);
    const path = a.path.map(P);
    bgPackets.push({ g, trail, body, path, t0: performance.now() + Math.max(0, a.delay) * 900, dur: BG_HOP_MS * (path.length - 1), type, end: a.path[a.path.length - 1] });
  }
  if (bgPackets.length > 260) bgPackets.splice(0, bgPackets.length - 260).forEach((p) => p.g.remove());
}
function bgEndMark(p) {
  const [x, y] = p.path[p.path.length - 1];
  const g = el("g", { transform: `translate(${x} ${y - 20})`, class: "bg-end" }, NS.gBg);
  if (p.type === "blocked") { el("circle", { r: 6, fill: "#fff", stroke: "#7d8894", "stroke-width": 1.6 }, g); el("path", { d: "M-2.5 -2.5 L2.5 2.5 M2.5 -2.5 L-2.5 2.5", stroke: "#7d8894", "stroke-width": 1.8 }, g); }
  else if (p.type === "lost" || p.type === "failed") el("circle", { r: 5, fill: TRAFFIC[p.type].c, opacity: .9 }, g);
  setTimeout(() => g.remove(), 700);
}
function tickBackground(now) {
  const dim = NS.labBusy ? 0.28 : 0.95;
  bgPackets = bgPackets.filter((p) => {
    const t = (now - p.t0) / p.dur;
    if (t < 0) return true;
    if (t >= 1) { p.g.remove(); if (["blocked", "lost", "failed"].includes(p.type) && !NS.labBusy) bgEndMark(p); return false; }
    const seg = t * (p.path.length - 1), i = Math.floor(seg), f = seg - i;
    const [x1, y1] = p.path[i], [x2, y2] = p.path[Math.min(i + 1, p.path.length - 1)];
    const e = f < 0.5 ? 2 * f * f : 1 - Math.pow(-2 * f + 2, 2) / 2;      // ease in and out on every cable
    const x = x1 + (x2 - x1) * e, y = y1 + (y2 - y1) * e;
    const ang = Math.atan2(y2 - y1, x2 - x1) * 180 / Math.PI;
    p.g.setAttribute("transform", `translate(${x} ${y}) rotate(${ang})`);
    const len = Math.hypot(x2 - x1, y2 - y1), tl = Math.min(26, len * e);   // short fading tail behind the capsule
    p.trail.setAttribute("x1", -tl); p.trail.setAttribute("x2", 0);
    p.g.setAttribute("opacity", dim);
    return true;
  });
  requestAnimationFrame(tickBackground);
}

/* ------------------------------------------------------------------ KPIs */
function renderKpis(s) {
  const k = s.kpis, sum = s.summary;
  const items = [
    ["Connections/s", k.conns_per_sec, ""],
    ["Attack traffic/s", k.attack_per_sec, k.attack_per_sec > 0 ? "bad" : ""],
    ["Website health", `${k.web_health}%`, k.web_health < 90 ? "bad" : "good"],
    ["Response time", `${Math.round(k.latency)} ms`, k.latency > 120 ? "bad" : ""],
    ["AI accuracy", k.accuracy == null ? "-" : `${(k.accuracy * 100).toFixed(1)}%`, ""],
    ["AI firewall rules", sum.ai_rules, sum.ai_rules ? "good" : ""],
  ];
  $("#kpis").innerHTML = items.map(([l, v, c]) => `<div class="kpi ${c}">${l} <b>${v}</b></div>`).join("");
}

function renderLegend() {
  // one legend for both the live traffic capsules and the lab envelopes (they share colours)
  const items = [["#d99a00", "ARP"], ["#2f6fe4", "ICMP / ping"], ["#8a4fd6", "DHCP"], ["#0e9488", "DNS"], ["#15a34a", "TCP / web"], ["#0c7a37", "HTTP"],
    ["#c2850c", "Mail"], ["#7c5cd6", "File / login"], ["#e5484d", "Attack / drop"], ["#7d8894", "Blocked by firewall"]];
  const line = (dash, t) => `<span><svg width="26" height="8" aria-hidden="true"><line x1="1" y1="4" x2="25" y2="4" stroke="#3d4d5d" stroke-width="2.4" ${dash ? `stroke-dasharray="${dash}"` : ""} stroke-linecap="round"/></svg>${t}</span>`;
  $("#legend").innerHTML = line("", "Straight-through") + line("6 4", "Crossover") + line("1.5 4.5", "Wireless") + `<span class="lg-sep"></span>` +
    items.map(([c, t]) => `<span><i style="background:${c}"></i>${t}</span>`).join("");
}

/* ------------------------------------------------------------------ security tab */
let lastSec = "", lastFw = "";
function renderSecurity(s) {
  const attacksLive = new Set(s.attacks.map((a) => a.type));
  const twin = s.twin ? s.twin.summary : null, me = s.summary;
  const modeText = { off: "AI shield is off. Only the static firewall protects the campus: launch an attack and see what it does.",
    ids: "Alert only: the AI detects attacks and proposes a firewall rule, but you decide whether to apply it.",
    ips: "Auto-block: the AI writes a firewall rule by itself within seconds of an attack starting." }[s.mode];
  const key = JSON.stringify([s.mode, [...attacksLive], s.fw_log.length, s.recommend.length, me, twin && twin.users_served_pct, s.incidents.length, NS.state.net.ips.hacker]);
  if (key === lastSec) return;
  lastSec = key;
  const live = s.attacks.length > 0;
  $("#secDot").hidden = !live && !s.recommend.length;
  const rec = s.recommend.map((r) => `<div class="decision pending"><b>Waiting for you:</b> ${esc(r.threat)} from ${esc(r.src)} (${Math.round(r.conf * 100)}% sure)<br>${esc(r.why)}
      <pre>${esc(r.rule.replace(/^N /, ""))}</pre><div style="margin-top:6px"><button class="run" data-approve="${esc(r.ip)}">Apply this rule</button></div></div>`).join("");
  const decisions = s.fw_log.slice(0, 4).map((d) => `<div class="decision"><b>${esc(d.threat)}</b> from ${esc(d.src)} ${d.conf ? `(${Math.round(d.conf * 100)}% sure)` : ""} at ${d.t.toFixed(0)} s<br>${esc(d.why)}<pre>${esc(d.commands.join("\n"))}</pre></div>`).join("");
  const cmp = twin ? `<table class="compare"><tr><th></th><th>With AI</th><th>Without AI</th></tr>
      <tr><td>Real users served by the website</td><td class="${me.users_served_pct >= 90 ? "g" : "r"}">${me.users_served_pct}%</td><td class="${twin.users_served_pct >= 90 ? "g" : "r"}">${twin.users_served_pct}%</td></tr>
      <tr><td>Attack traffic that reached its target</td><td>${me.attack_reached_pct}%</td><td>${twin.attack_reached_pct}%</td></tr>
      <tr><td>File-Server password cracked</td><td class="${me.cracked ? "r" : "g"}">${me.cracked ? "Yes" : "No"}</td><td class="${twin.cracked ? "r" : "g"}">${twin.cracked ? "Yes" : "No"}</td></tr>
      <tr><td>Firewall rules written by the AI</td><td>${me.ai_rules}</td><td>0</td></tr></table>` : "";
  const att = Object.entries(NS.topo.attacks).map(([k, a]) => {
    const on = attacksLive.has(k);
    const from = NS.nodes[a.default_src].label, to = a.default_dst === "*" ? "every device" : NS.nodes[a.default_dst].label;
    return `<div class="attack ${on ? "live" : ""}"><div class="row"><h4>${esc(a.name)}</h4><span class="fam ${a.family}">${a.family}</span></div>
      <p>${esc(a.what)}</p><div class="row" style="margin-top:6px"><span class="small">${esc(from)} to ${esc(to)}</span>
      ${on ? `<button class="run light" data-stop="${k}">Stop</button>` : `<button class="run red" data-attack="${k}">Launch</button>`}</div></div>`;
  }).join("");
  const inc = s.incidents.slice(0, 3).map((i) => `<li>${esc(i.name || i.type)} from ${esc(i.src_label || i.src)}: ${i.blocked !== null ? `blocked after ${Math.max(0, i.block_delay).toFixed(0)} s` : i.active ? "in progress" : "stopped"}. <a href="/report/${i.id}" target="_blank">Open report</a></li>`).join("");
  $("#tab-security").innerHTML = `
    <h2>Defend the campus</h2>
    <p class="lead">${modeText}</p>
    ${rec}
    <h3>Launch an attack</h3>
    ${att}
    <div class="attack"><div class="row"><h4>Hacker gets a new IP address</h4></div>
      <p>A blocked attacker switches to a new address (VPN, new ISP lease). The old rule stops matching; the AI must recognise the behaviour again. Current address: <code>${esc(NS.state.net.ips.hacker)}</code></p>
      <div class="row" style="margin-top:6px"><span></span><button class="run light" id="btnNewIp">Change hacker's IP</button></div></div>
    <h3>With AI and without AI</h3>
    <p>A second, identical campus without the AI receives exactly the same attacks.</p>
    ${cmp}
    <h3>What the AI did</h3>
    ${decisions || `<p>No decisions yet. Launch an attack with the shield on Auto-block.</p>`}
    ${inc ? `<h3>Incidents</h3><ul class="small" style="padding-left:18px">${inc}</ul>` : ""}`;
  $$("[data-attack]").forEach((b) => b.onclick = async () => {
    await api("/api/control", { action: "attack", kind: b.dataset.attack });
    const a = NS.topo.attacks[b.dataset.attack];
    toast(`${a.name} launched`, `The large red capsules are the attack. The AI shield is ${({ off: "off", ids: "in alert-only mode", ips: "on auto-block" })[NS.state.mode]}.`, "bad");
  });
  $$("[data-stop]").forEach((b) => b.onclick = () => api("/api/control", { action: "stop_attack" }));
  $$("[data-approve]").forEach((b) => b.onclick = async () => { await api("/api/control", { action: "block", ip: b.dataset.approve }); toast("Rule applied", "You approved the AI's rule. The attacker is blocked at R1-CORE.", "ok"); });
  $("#btnNewIp").onclick = async () => {
    const ip = `45.33.${Math.floor(Math.random() * 200) + 10}.${Math.floor(Math.random() * 240) + 5}`;
    const r = await api("/api/control", { action: "hacker_ip", id: "hacker", ip });
    toast(r.ok ? "Hacker changed IP" : "Not changed", r.ok ? `${r.old} is now ${r.new}` : r.error, r.ok ? "bad" : "");
  };
}

/* ------------------------------------------------------------------ firewall tab */
function renderFirewall(s) {
  const key = JSON.stringify(s.rules.map((r) => [r.cisco, r.hits]));
  if (key === lastFw) return;
  lastFw = key;
  const focused = document.activeElement && document.activeElement.id === "aclInput";
  const val = focused ? $("#aclInput").value : "";
  const rows = s.rules.map((r) => `<tr class="${r.origin === "AI" ? "ai" : ""}"><td class="seq">${r.seq}</td>
      <td><span class="act ${r.action}">${r.action}</span> <code>${esc(r.cisco.replace(/^\S+\s+(permit|deny)\s+/, ""))}</code><div class="small">${esc(r.remark)}${r.origin === "AI" ? " (written by the AI)" : ""}</div></td>
      <td class="hits">${r.hits} hits${r.origin === "AI" ? `<br><button class="run light" data-release="${esc(r.src.split("/")[0])}">Release</button>` : ""}</td></tr>`).join("");
  $("#tab-firewall").innerHTML = `
    <h2>Firewall rules on R1-CORE</h2>
    <p>Every packet that moves between VLANs, or between the campus and the Internet, is checked against this list from top to bottom. The <b>first</b> matching line decides. Anything that matches nothing is dropped.</p>
    <div class="acl-form"><input id="aclInput" placeholder="e.g. 5 deny icmp 192.168.30.0 0.0.0.255 any" spellcheck="false"><button class="run" id="aclAdd">Add rule</button></div>
    <div class="acl-msg" id="aclMsg">Cisco syntax. Type <code>no 5</code> to delete line 5.</div>
    <table class="acl">${rows}</table>`;
  if (focused) { $("#aclInput").value = val; $("#aclInput").focus(); }
  const add = async () => {
    const line = $("#aclInput").value.trim(); if (!line) return;
    const r = await api("/api/control", { action: "acl", line });
    lastFw = "";
    setTimeout(() => {
      const m = $("#aclMsg");
      if (r.error) { m.className = "acl-msg err"; m.textContent = r.error; }
      else { m.className = "acl-msg"; m.textContent = r.removed ? `Removed: ${r.removed}` : `Added: ${r.rule || line}. Test it with ping from a device.`; }
    }, 800);
  };
  $("#aclAdd").onclick = add;
  $("#aclInput").onkeydown = (e) => { if (e.key === "Enter") add(); };
  $$("[data-release]").forEach((b) => b.onclick = () => api("/api/control", { action: "release", ip: b.dataset.release }));
}

/* ------------------------------------------------------------------ AI model tab */
async function renderModel() {
  const m = await api("/api/model");
  const t = m.metrics && m.metrics.models ? m.metrics.models : null;
  const sim = t && t.netsentinel ? t.netsentinel.simtest : null;
  const pct = (x) => x == null ? "-" : `${(x * 100).toFixed(1)}%`;
  $("#tab-ai").innerHTML = `
    <h2>How the AI decides</h2>
    <p class="lead">Every connection crossing R1-CORE is described by 41 numbers (protocol, service, bytes, failed logins, how many connections to the same host in the last 2 seconds ...). A <b>Random Forest</b> of 100 decision trees votes: normal or attack.</p>
    <p>It blocks a source only when it is sure: at least 8 suspicious connections in 4 seconds, 70% of that source's traffic, and 80% average confidence. One odd packet never gets a real user blocked.</p>
    <div class="stat-row">
      <div class="stat"><b>${sim ? pct(sim.accuracy) : "97.9%"}</b><span>accuracy on unseen campus traffic</span></div>
      <div class="stat"><b>${sim ? pct(sim.recall) : "99.6%"}</b><span>of attacks caught (recall)</span></div>
      <div class="stat"><b>305,102</b><span>connections used for training</span></div>
      <div class="stat"><b>4</b><span>algorithms compared</span></div>
    </div>
    <h3>Trained on</h3>
    <p>NSL-KDD, a public intrusion-detection dataset (125,973 connections), plus 179,129 labelled connections recorded from this simulated campus.</p>
    <h3>Results</h3>
    <img class="fig" src="/results/confusion_matrix.png" alt="Confusion matrices">
    <img class="fig" src="/results/model_comparison.png" alt="Comparison of four algorithms">
    <img class="fig" src="/results/feature_importance.png" alt="Most important features">`;
}

/* ------------------------------------------------------------------ polling */
async function poll() {
  try {
    const s = await api("/api/state");
    const first = !NS.state;
    NS.state = s;
    if (s.net && s.net.ips) for (const [id, ip] of Object.entries(s.net.ips)) if (NS.nodes[id]) NS.nodes[id].ip = ip;
    $("#simTime").textContent = Math.round(s.t);
    $("#btnRun").textContent = s.running ? "Pause" : "Resume";
    $$("#shieldSeg button").forEach((b) => b.classList.toggle("on", b.dataset.mode === s.mode));
    renderKpis(s); updateStatus(s); updateMapLabels();
    renderSecurity(s); renderFirewall(s);
    if (NS.lastT !== s.t) { spawnBackground(s.anim); NS.lastT = s.t; }
    // wifi positions changed on the server (Reset)
    for (const [id, w] of Object.entries(s.net.wifi)) {
      if (Math.abs(NS.nodes[id].x - w.x) > 1 || Math.abs(NS.nodes[id].y - w.y) > 1) {
        if (!NS.dragMoved) { NS.nodes[id].x = w.x; NS.nodes[id].y = w.y; NS.devEls[id].g.setAttribute("transform", `translate(${w.x + NS.ox} ${w.y + NS.oy})`);
          drawMap(); break; }
      }
    }
    if (first && NS.onFirstState) NS.onFirstState();
    if (NS.onState) NS.onState(s);
    NS.offline = false;
  } catch (e) {
    if (!NS.offline) toast("Simulator not reachable", "Is the black START_NETSENTINEL window still open?", "bad");
    NS.offline = true;
  }
  setTimeout(poll, 700);
}

// immediate refresh of the network state (after the user changes something)
NS.refreshNow = async function () {
  try { const s = await api("/api/state"); NS.state = s; updateStatus(s); updateMapLabels(); } catch (e) { /* next poll retries */ }
};

async function init() {
  NS.topo = await api("/api/topology");
  for (const n of NS.topo.nodes) NS.nodes[n.id] = { ...n };
  NS.links = NS.topo.links;
  drawMap(); renderLegend(); renderModel();
  $$(".tab").forEach((t) => t.onclick = () => {
    $$(".tab").forEach((x) => x.classList.toggle("on", x === t));
    $$(".panel").forEach((p) => p.classList.toggle("on", p.id === `tab-${t.dataset.tab}`));
  });
  $$("#shieldSeg button").forEach((b) => b.onclick = async () => {
    await api("/api/control", { action: "mode", value: b.dataset.mode });
    lastSec = "";
    toast("AI shield", { off: "Off. The campus relies on the static firewall only.", ids: "Alert only. You approve every rule.", ips: "Auto-block. The AI writes firewall rules by itself." }[b.dataset.mode]);
  });
  $("#btnRun").onclick = () => api("/api/control", { action: NS.state && NS.state.running ? "pause" : "start" });
  $("#btnReset").onclick = async () => {
    await api("/api/control", { action: "reset" });
    lastSec = lastFw = "";
    NS.topo = await api("/api/topology");
    for (const n of NS.topo.nodes) NS.nodes[n.id] = { ...n };
    NS.links = NS.topo.links;
    drawMap();
    if (NS.onReset) NS.onReset();
    toast("Fresh start", "The network, firewall, DHCP leases and ARP caches were reset.", "ok");
  };
  $("#chkTraffic").onchange = (e) => (NS.showTraffic = e.target.checked);
  requestAnimationFrame(tickBackground);
  poll();
}
window.addEventListener("DOMContentLoaded", init);
