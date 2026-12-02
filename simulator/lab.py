"""
lab.py - The hands-on network lab.

When a user types a command on a device (ping, ipconfig /renew, nslookup,
opening the campus website ...) this module works out, frame by frame, what a
real network would do:

  * the host decides: is the destination in MY subnet?  -> deliver directly
                                                        -> otherwise use the default gateway
  * ARP finds the MAC address of the next hop (broadcast request, unicast reply)
  * switches learn source MAC addresses and flood frames for unknown destinations
  * routers lower the TTL, rewrite the Ethernet header and check the ACL
  * the firewall translates private addresses (NAT / PAT)
  * DHCP hands out addresses (Discover, Offer, Request, Acknowledge)
  * DNS turns names into addresses (UDP 53)
  * TCP opens a connection with the three-way handshake before HTTP runs

Every frame becomes a "step" that the dashboard animates on the map and shows
layer by layer (TCP/IP model). The result of each command is printed in the
same format as Windows / Cisco IOS.
"""
import random
import time
from ipaddress import ip_address, ip_network

from topology import ROUTERS, SWITCHES, WIRELESS, ZONES, lkey
from netops import (INIT_TTL, PAT_ADDR, PUBLIC_TO_INSIDE, STATIC_NAT, _link_ms, cisco_mac, mac, node_mac)

BCAST = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"
DNS_SERVER = "192.168.20.10"
VLAN_ZONES = {10: "staff", 20: "servers", 30: "guest", 40: "finance"}
ZONE_VLAN = {z: v for v, z in VLAN_ZONES.items()}
R1_VLAN_IP = {v: f"192.168.{v}.1" for v in VLAN_ZONES}
DHCP_ZONES = {"staff": ("STAFF", 24), "guest": ("GUEST", 2), "finance": ("FINANCE", 24)}
POOL_FIRST, POOL_LAST = 21, 254          # .1-.20 are excluded (gateway, printers, servers)

# Names the campus DNS server knows (and what the outside world sees for the campus)
DNS_INSIDE = {"portal.campus.edu": "192.168.20.11", "www.campus.edu": "192.168.20.11",
              "campus.edu": "192.168.20.11", "mail.campus.edu": "192.168.20.12",
              "files.campus.edu": "192.168.20.13", "dns.campus.edu": "192.168.20.10",
              "google.com": "8.8.8.8", "www.google.com": "8.8.8.8", "dns.google": "8.8.8.8"}
DNS_OUTSIDE = {k: STATIC_NAT.get(v, v) for k, v in DNS_INSIDE.items()}
PROTO_NO = {"icmp": "1 (ICMP)", "tcp": "6 (TCP)", "udp": "17 (UDP)"}


def _mask_ok(mask):
    try:
        bits = bin(int(ip_address(mask)))[2:].zfill(32)
        return "01" not in bits
    except ValueError:
        return False


def _net(ip, mask):
    return ip_network(f"{ip}/{mask}", strict=False)


def L(name, rows):
    return {"name": name, "rows": [[k, str(v)] for k, v in rows]}


class Lab:
    def __init__(self, sim):
        self.sim = sim
        self.reset()

    @property
    def topo(self):
        return self.sim.topo

    @property
    def fw(self):
        return self.sim.fw

    # ------------------------------------------------------------------ state
    def reset(self):
        topo = self.topo
        self.cfg = {}
        for n in topo.nodes.values():
            if not n.is_host:
                continue
            if n.zone == "internet":
                self.cfg[n.id] = {"mode": "static", "ip": n.ip, "mask": "255.255.255.0", "gw": "203.0.113.1",
                                  "dns": "8.8.8.8", "lease": None}
            else:
                mode = "dhcp" if n.zone in DHCP_ZONES else "static"
                self.cfg[n.id] = {"mode": mode, "ip": n.ip, "mask": "255.255.255.0",
                                  "gw": n.gw if n.ip else "", "dns": DNS_SERVER if n.ip else "",
                                  "lease": time.time() if (mode == "dhcp" and n.ip) else None}
        now = time.time()
        self.arp = {d: {} for d in topo.nodes}
        # router-to-router links and the Internet side are already resolved (static / long-lived)
        def seed(dev, ip, mac_):
            self.arp[dev][ip] = (mac_, now, "static")
        seed("r1", "10.0.0.1", mac("fw", "inside", "firewall"))
        seed("fw", "10.0.0.2", mac("r1", "G0/0", "router"))
        seed("fw", "203.0.113.1", mac("isp", "G0/0", "router"))
        seed("isp", "203.0.113.2", mac("fw", "outside", "firewall"))
        for h in ("inet_srv", "inet_users", "hacker"):
            seed("isp", topo.nodes[h].ip, node_mac(topo, h))
            seed(h, "203.0.113.1", mac("isp", topo.link("isp", h)["port"]["isp"], "router"))
        self.mac = {s: {} for s in SWITCHES}
        self.bindings = {}
        for hid, c in self.cfg.items():
            if c["mode"] == "dhcp" and c["ip"]:
                self.bindings[c["ip"]] = {"host": hid, "mac": node_mac(topo, hid), "since": now}
        self.last_ip = {}
        self.xlate = {}                 # PAT translations made by the lab: public port -> inside ip

    # ------------------------------------------------------------------ helpers
    def label(self, nid):
        return self.topo.nodes[nid].label

    def host_ip(self, nid):
        return self.cfg[nid]["ip"] if nid in self.cfg else self.topo.nodes[nid].ip

    def owns_ip(self, nid, ip):
        if nid in self.cfg:
            return self.cfg[nid]["ip"] == ip
        if nid == "r1":
            return ip in R1_VLAN_IP.values() or ip == "10.0.0.2"
        if nid == "fw":
            return ip in ("10.0.0.1", "203.0.113.2")
        if nid == "isp":
            return ip == "203.0.113.1"
        return False

    def iface(self, dev, domain):
        """(name, ip, mac) of device `dev` in broadcast domain `domain`."""
        if dev in self.cfg:
            return "eth0" if dev not in WIRELESS else "wlan0", self.cfg[dev]["ip"] or "0.0.0.0", node_mac(self.topo, dev)
        if dev == "r1":
            if domain[0] == "vlan":
                v = ZONE_VLAN[domain[1]]
                return f"Gi0/1.{v}", R1_VLAN_IP[v], mac("r1", "G0/1", "router")
            return "Gi0/0", "10.0.0.2", mac("r1", "G0/0", "router")
        if dev == "fw":
            if "isp" in domain:
                return "outside", "203.0.113.2", mac("fw", "outside", "firewall")
            return "inside", "10.0.0.1", mac("fw", "inside", "firewall")
        if dev == "isp":
            other = [d for d in domain[1:] if d != "isp"]
            if other and other[0] != "fw":
                port = self.topo.link("isp", other[0])["port"]["isp"]
                return port, "203.0.113.1", mac("isp", port, "router")
            return "Gi0/0", "203.0.113.1", mac("isp", "G0/0", "router")
        return "-", "", node_mac(self.topo, dev)

    def domain_of(self, dev, toward=None):
        """Broadcast domain a host sits in."""
        n = self.topo.nodes[dev]
        if n.zone in ZONE_VLAN:
            return ("vlan", n.zone)
        return ("link", dev, "isp")

    def vlan_no(self, domain):
        return ZONE_VLAN.get(domain[1]) if domain[0] == "vlan" else None

    def l2(self, a, b):
        return self.topo._l2(a, b)

    def connected(self, h):
        """Does this host have a working cable / Wi-Fi association?"""
        if h in self.topo.wifi_down:
            return False
        nbrs = self.topo.adj[h]
        return any(self.topo.usable(h, x) for x in nbrs)

    def link_reason(self, h):
        """Why a host has no working link: Wi-Fi, an unplugged cable or the wrong cable type."""
        if h in WIRELESS:
            return "not connected to Wi-Fi"
        for x in self.topo.adj[h]:
            if not self.topo.usable(h, x):
                return self.topo.down_reason(h, x)
        return "network cable unplugged"

    def arp_get(self, dev, ip):
        e = self.arp[dev].get(ip)
        if not e:
            return None
        age = time.time() - e[1]
        limit = 14400 if dev in ROUTERS else 120
        if e[2] != "static" and age > limit:
            del self.arp[dev][ip]
            return None
        return e[0]

    def ms(self, path, rng):
        return sum(_link_ms(self.topo, path[i], path[i + 1], rng) for i in range(len(path) - 1))

    # ------------------------------------------------------------------ switches
    def learn(self, path, smac, vlan, notes):
        for i, x in enumerate(path):
            if x in SWITCHES and 0 < i:
                port = self.topo.link(x, path[i - 1])["port"][x]
                old = self.mac[x].get(smac)
                self.mac[x][smac] = (port, vlan, time.time())
                if not old:
                    notes.append(f"{self.label(x)} learned MAC {smac} on port {port}")

    def flood_tree(self, start, domain):
        """Edges a broadcast frame travels in a VLAN (BFS through the switches)."""
        zone = domain[1] if domain[0] == "vlan" else None
        edges, depth, seen, q = [], {start: 0}, {start}, [start]
        while q:
            cur = q.pop(0)
            if cur != start and cur not in SWITCHES:
                continue
            for nxt in self.topo.adj[cur]:
                if nxt in seen or not self.topo.usable(cur, nxt):
                    continue
                n = self.topo.nodes[nxt]
                if domain[0] == "vlan":
                    member = (nxt == "r1") or (nxt in SWITCHES and (n.zone == zone or nxt == "core_sw")) or \
                             (n.is_host and n.zone == zone)
                    if cur == "guest_ap" and nxt in WIRELESS and start in WIRELESS:
                        member = False            # AP client isolation: guests never hear each other
                else:
                    member = nxt in domain[1:]
                if not member:
                    continue
                seen.add(nxt)
                depth[nxt] = depth[cur] + 1
                edges.append([cur, nxt, depth[cur]])
                q.append(nxt)
        return edges

    def unicast_tree(self, path, dmac, vlan, notes):
        """Path edges, plus flooding where a switch does not know the destination MAC yet."""
        edges = [[path[i], path[i + 1], i] for i in range(len(path) - 1)]
        for i, x in enumerate(path):
            if x in SWITCHES and 0 < i < len(path) - 1:
                if dmac in self.mac[x]:
                    notes.append(f"{self.label(x)} knows {dmac} is on {self.mac[x][dmac][0]}: forwards only there")
                else:
                    notes.append(f"{self.label(x)} does not know {dmac} yet: floods the frame to all ports in the VLAN")
                    for nxt in self.topo.adj[x]:
                        if nxt in (path[i - 1], path[i + 1]) or not self.topo.usable(x, nxt):
                            continue
                        n = self.topo.nodes[nxt]
                        if (n.is_host and n.zone == self.topo.nodes[x].zone) or nxt == "core_sw":
                            if not (x == "guest_ap" and nxt in WIRELESS):
                                edges.append([x, nxt, i])
        return edges

    # ------------------------------------------------------------------ ARP
    def arp_owner(self, asker, domain, ip):
        """Which device answers an ARP request for `ip` in this broadcast domain?"""
        if domain[0] == "link":
            for d in domain[1:]:
                if d != asker and self.owns_ip(d, ip):
                    return d, None
            return None, "nobody on this link has that address"
        zone = domain[1]
        if ip == R1_VLAN_IP[ZONE_VLAN[zone]]:
            return ("r1", None) if self.l2(asker, "r1") else (None, "no working path to R1-CORE")
        for h, c in self.cfg.items():
            if c["ip"] == ip and h != asker and self.topo.nodes[h].zone == zone:
                if asker in WIRELESS and h in WIRELESS:
                    return None, "GUEST-AP client isolation: guests cannot reach each other"
                if not self.l2(asker, h):
                    if not self.connected(h):
                        return None, f"{self.label(h)} cannot answer: {self.link_reason(h)}"
                    return None, f"{self.label(h)} is not reachable (a cable on the way is down)"
                return h, None
        return None, f"no device in {ZONES[zone]['name']} has the address {ip}"

    def do_arp(self, dev, domain, ip, steps):
        """Resolve ip -> MAC for `dev` (adds the ARP request/reply steps). Returns (owner, mac, reason)."""
        known = self.arp_get(dev, ip)
        if known:
            owner = next((d for d in self.topo.nodes if self.owns_ip(d, ip) and
                          self.iface(d, domain)[2] == known), None)
            if owner:
                return owner, known, None
        name, my_ip, my_mac = self.iface(dev, domain)
        vlan = self.vlan_no(domain)
        notes = [f"{self.label(dev)} has no ARP entry for {ip}: asks everyone in the network (broadcast)"]
        tree = self.flood_tree(dev, domain)
        owner, why = self.arp_owner(dev, domain, ip)
        first = self.l2(dev, owner) if owner else None
        self.learn(first or [dev] + [e[1] for e in tree[:1]], my_mac, vlan, notes)
        steps.append({
            "kind": "arp", "label": "ARP Request", "bcast": True, "tree": tree, "path": first or [],
            "info": f"Who has {ip}? Tell {my_ip}",
            "layers": [L("Ethernet II  ·  Network Access layer (L2)",
                         [("Destination MAC", f"{BCAST} (broadcast)"), ("Source MAC", my_mac),
                          ("EtherType", "0x0806 ARP"), ("802.1Q tag", f"VLAN {vlan} on trunk links" if vlan else "none")]),
                       L("ARP  ·  Network Access layer (L2)",
                         [("Operation", "1 = Request"), ("Sender MAC", my_mac), ("Sender IP", my_ip),
                          ("Target MAC", f"{ZERO_MAC} (unknown)"), ("Target IP", ip)])],
            "notes": notes, "drop": None if owner else {"at": dev, "reason": f"No ARP reply: {why}"}})
        if not owner:
            return None, None, why
        oname, oip, omac = self.iface(owner, domain)
        back = self.l2(owner, dev)
        notes2 = [f"{self.label(owner)} recognises its own address {ip} and replies directly (unicast)"]
        self.learn(back, omac, vlan, notes2)
        notes2.append(f"{self.label(dev)} stores {ip} -> {omac} in its ARP cache")
        steps.append({
            "kind": "arp", "label": "ARP Reply", "bcast": False, "path": back, "tree": self.unicast_tree(back, my_mac, vlan, []),
            "info": f"{ip} is at {omac}",
            "layers": [L("Ethernet II  ·  Network Access layer (L2)",
                         [("Destination MAC", my_mac), ("Source MAC", omac), ("EtherType", "0x0806 ARP")]),
                       L("ARP  ·  Network Access layer (L2)",
                         [("Operation", "2 = Reply"), ("Sender MAC", omac), ("Sender IP", ip),
                          ("Target MAC", my_mac), ("Target IP", my_ip)])],
            "notes": notes2, "drop": None})
        now = time.time()
        self.arp[dev][ip] = (omac, now, "dynamic")
        self.arp[owner].setdefault(my_ip, (my_mac, now, "dynamic"))
        return owner, omac, None

    # ------------------------------------------------------------------ routing
    def next_hop(self, cur, dst_ip, src):
        """(next-hop ip, broadcast domain, note) as decided by device `cur`'s routing logic,
        or (None, None, reason) when it has no route."""
        d = ip_address(dst_ip)
        if cur in self.cfg:
            c = self.cfg[cur]
            dom = self.domain_of(cur)
            if self.topo.nodes[cur].zone == "internet":
                return "203.0.113.1", dom, "Internet host: everything goes to the ISP router"
            net = _net(c["ip"], c["mask"])
            if d in net:
                return dst_ip, dom, (f"{dst_ip} is in MY network {net} -> deliver it directly "
                                     f"(Layer 2, through the switch - no router needed)")
            if not c["gw"]:
                return None, None, "no default gateway is configured"
            return c["gw"], dom, (f"{dst_ip} is NOT in my network {net} -> send it to my default gateway {c['gw']}")
        if cur == "r1":
            for v, z in VLAN_ZONES.items():
                if d in ip_network(f"192.168.{v}.0/24"):
                    return dst_ip, ("vlan", z), f"R1-CORE routing table: {dst_ip} is directly connected on Gi0/1.{v} (VLAN {v})"
            if d in ip_network("10.0.0.0/30"):
                return dst_ip, ("link", "r1", "fw"), "R1-CORE: 10.0.0.0/30 is directly connected on Gi0/0"
            return "10.0.0.1", ("link", "r1", "fw"), "R1-CORE routing table: default route 0.0.0.0/0 via 10.0.0.1 (FW-EDGE)"
        if cur == "fw":
            if d in ip_network("192.168.0.0/16") or dst_ip == "10.0.0.2":
                return "10.0.0.2", ("link", "fw", "r1"), "FW-EDGE: campus networks are inside, via R1-CORE"
            return "203.0.113.1", ("link", "fw", "isp"), "FW-EDGE: default route to the ISP (outside)"
        if cur == "isp":
            if any(d in ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")):
                return None, None, "ISP-Router: private addresses (RFC 1918) are not routed on the Internet"
            for h in ("inet_srv", "inet_users", "hacker"):
                if self.cfg[h]["ip"] == dst_ip:
                    return dst_ip, ("link", h, "isp"), f"ISP-Router: {dst_ip} is a directly connected customer"
            if d in ip_network("203.0.113.0/24") and dst_ip != "203.0.113.1":
                return "203.0.113.2", ("link", "isp", "fw"), "ISP-Router: 203.0.113.0/24 belongs to the campus firewall"
            return None, None, "ISP-Router: destination network unreachable"
        return None, None, "not a Layer-3 device"

    def forward(self, src, pkt, steps, rng, ttl=None):
        """Carry one IP packet from device `src` until it is delivered, dropped or its TTL expires.
        pkt: {src_ip, dst_ip, proto, l4: [(k,v)], app: (name, rows) or None, kind, label, info, reply}
        Returns {ok, dst, at, reason, ms, hops, expired_at}."""
        cur = src
        ttl = ttl if ttl is not None else INIT_TTL.get(self.topo.nodes[src].kind, 255)
        total_ms, hops, first = 0.0, [], True
        while True:
            if first and cur in self.cfg and self.topo.nodes[cur].zone != "internet":
                if not self.cfg[cur]["ip"]:
                    reason = "this computer has no IP address (DHCP not completed / released)"
                    return {"ok": False, "at": cur, "reason": reason, "ms": 0, "hops": hops, "kind": "noip"}
                if not self.connected(cur):
                    reason = self.link_reason(cur)
                    return {"ok": False, "at": cur, "reason": reason, "ms": 0, "hops": hops, "kind": "nolink"}
            pre = []
            if cur == "fw" and not first:
                dpub = pkt["dst_ip"]
                if dpub in PUBLIC_TO_INSIDE:
                    pkt["dst_ip"] = PUBLIC_TO_INSIDE[dpub]
                    pre.append(f"NAT (static): destination {dpub} -> {pkt['dst_ip']}")
                elif dpub == PAT_ADDR and pkt.get("pat_back"):
                    pkt["dst_ip"] = pkt["pat_back"]
                    pre.append(f"PAT: reply for {dpub} translated back to {pkt['dst_ip']}")
            nh, dom, note = self.next_hop(cur, pkt["dst_ip"], src)
            if nh is None:
                steps.append({"kind": "fail", "label": "No route", "path": [cur], "info": note, "notes": [note],
                              "layers": [], "drop": {"at": cur, "reason": note}})
                return {"ok": False, "at": cur, "reason": note, "ms": total_ms, "hops": hops, "kind": "noroute"}
            decision = [note] + pre
            # ---- ACL on R1 (only for traffic that crosses it, and not for replies of allowed connections)
            if cur == "r1" and not first and not pkt.get("reply"):
                ok, rule = self.fw.evaluate(pkt["src_ip"], pkt["dst_ip"], pkt["proto"], pkt.get("dport", 0))
                line = rule.cisco() if rule else "deny ip any any (implicit deny)"
                who = "AI rule" if rule is not None and rule.origin == "AI" else "ACL CAMPUS_EDGE line"
                if not ok:
                    reason = f"Dropped by {who}: {line}"
                    steps.append({"kind": "fail", "label": "Dropped by ACL", "path": [cur], "info": reason,
                                  "notes": [f"R1-CORE checks ACL CAMPUS_EDGE top to bottom; first match: {line}"],
                                  "layers": [], "drop": {"at": cur, "reason": reason}})
                    return {"ok": False, "at": cur, "reason": reason, "ms": total_ms, "hops": hops, "kind": "acl",
                            "rule": line}
                decision.append(f"ACL CAMPUS_EDGE: permitted by '{line}'")
            elif cur == "r1" and pkt.get("reply") and not first:
                decision.append("Return traffic of a connection that was already allowed - passes the ACL")
            # ---- source NAT on the firewall (inside -> outside)
            if cur == "fw" and not first:
                if "isp" in dom:
                    s = pkt["src_ip"]
                    if s.startswith("192.168."):
                        pub = STATIC_NAT.get(s)
                        if pub:
                            decision.append(f"NAT (static): source {s} -> {pub}")
                        else:
                            pub = PAT_ADDR
                            port = 20000 + rng.randrange(40000)
                            self.xlate[port] = s
                            decision.append(f"PAT: source {s}:{pkt.get('sport', '-')} -> {pub}:{port}")
                        pkt["src_ip"] = pub
            if cur in ROUTERS and not first:
                ttl -= 1
                decision.insert(0, f"{self.label(cur)} lowers the TTL to {ttl} and builds a new Ethernet header")
                if ttl <= 0:
                    steps.append({"kind": "fail", "label": "TTL expired", "path": [cur],
                                  "info": f"TTL reached 0 at {self.label(cur)}", "notes": decision[:1],
                                  "layers": [], "drop": {"at": cur, "reason": "TTL expired in transit"}})
                    return {"ok": False, "at": cur, "reason": "ttl", "ms": total_ms, "hops": hops, "kind": "ttl",
                            "expired_at": cur}
            # ---- ARP for the next hop, then the frame itself
            owner, nmac, why = self.do_arp(cur, dom, nh, steps)
            if owner is None:
                return {"ok": False, "at": cur, "reason": f"ARP for {nh} failed: {why}", "ms": total_ms, "hops": hops,
                        "kind": "arp", "arp_from": cur}
            path = self.l2(cur, owner)
            if not path:
                full = self.topo._l2(cur, owner, ignore_failures=True) or [cur]
                k = self.topo.break_index(full)
                k = k if k is not None else 0
                where = self.topo.down_reason(full[k], full[k + 1]) if len(full) > k + 1 else "no working path"
                steps.append({"kind": "fail", "label": "Link down", "path": full[:k + 1], "info": where,
                              "notes": [where], "layers": [], "drop": {"at": full[k], "reason": where}})
                return {"ok": False, "at": full[k], "reason": where, "ms": total_ms, "hops": hops, "kind": "nolink"}
            _, my_ip, my_mac = self.iface(cur, dom)
            vlan = self.vlan_no(dom)
            notes = decision[:]
            self.learn(path, my_mac, vlan, notes)
            tree = self.unicast_tree(path, nmac, vlan, notes)
            layers = [L("Ethernet II  ·  Network Access layer (L2)",
                        [("Destination MAC", nmac), ("Source MAC", my_mac), ("EtherType", "0x0800 IPv4"),
                         ("802.1Q tag", f"VLAN {vlan} on trunk links" if vlan else "none")]),
                      L("IPv4  ·  Internet layer (L3)",
                        [("Source IP", pkt["src_ip"]), ("Destination IP", pkt["dst_ip"]), ("TTL", ttl),
                         ("Protocol", PROTO_NO[pkt["proto"]]), ("Header length", "20 bytes")]),
                      L(pkt["l4name"], pkt["l4"])]
            layers += self.session_presentation(pkt)
            if pkt.get("app"):
                layers.append(L(pkt["app"][0], pkt["app"][1]))
            seg_ms = self.ms(path, rng)
            total_ms += seg_ms
            steps.append({"kind": pkt["kind"], "label": pkt["label"], "bcast": False, "path": path, "tree": tree,
                          "info": pkt["info"], "layers": layers, "notes": notes, "drop": None,
                          "ms": round(seg_ms, 2)})
            hops.append(owner)
            first = False
            if self.owns_ip(owner, pkt["dst_ip"]) and not (owner == "fw" and pkt.get("pat_back")):
                return {"ok": True, "dst": owner, "ms": total_ms, "hops": hops, "ttl": ttl, "at": owner}
            if owner not in ROUTERS:
                reason = f"{self.label(owner)} is not a router and the packet is not for it"
                return {"ok": False, "at": owner, "reason": reason, "ms": total_ms, "hops": hops, "kind": "other"}
            cur = owner

    # ------------------------------------------------------------------ OSI layers 5 and 6
    # TCP/IP merges them into the application layer; they are shown separately so that
    # every packet in the simulation panel can be read against the 7-layer OSI model.
    SESSION_STATE = {"SYN": "opening - handshake 1 of 3 (SYN)", "SYN, ACK": "opening - handshake 2 of 3 (SYN-ACK)",
                     "ACK": "open - handshake complete (ACK)", "PSH, ACK": "open - data is exchanged",
                     "FIN, ACK": "closing - FIN ends the session"}
    PRESENTATION = {80: ("HTTP text (ASCII / UTF-8 characters)", "none - plain HTTP; HTTPS on port 443 would add TLS encryption"),
                    53: ("binary DNS message (question + answer records)", "none - DNS is readable in a capture"),
                    67: ("binary DHCP message (options field)", "none"), 68: ("binary DHCP message (options field)", "none"),
                    23: ("plain-text characters (Telnet)", "none - the password can be read in a capture"),
                    22: ("encrypted byte stream (SSH)", "yes - SSH encrypts the whole session")}

    @staticmethod
    def session_presentation(pkt):
        """OSI layer 5 (session) and layer 6 (presentation) rows for a TCP or UDP packet."""
        if pkt.get("proto") not in ("tcp", "udp"):
            return []                                    # ICMP and ARP have no session or presentation layer
        a, b = (pkt["src_ip"], pkt["sport"]), (pkt["dst_ip"], pkt["dport"])
        if pkt["proto"] == "tcp":
            flags = next((v for k, v in pkt["l4"] if k == "Flags"), "")
            rows = [("Session", f"{a[0]}:{a[1]} <-> {b[0]}:{b[1]}"),
                    ("State", Lab.SESSION_STATE.get(flags, flags)),
                    ("Managed by", "TCP connection (opened by the handshake, closed by FIN)")]
        else:
            rows = [("Session", "none - one request, one reply"), ("Managed by", "nothing: UDP keeps no session state")]
        out = [L("Session  ·  OSI layer 5 (inside the TCP/IP application layer)", rows)]
        if pkt.get("app"):
            port = min(pkt["sport"], pkt["dport"])
            fmt, enc = Lab.PRESENTATION.get(port, ("application bytes", "none"))
            out.append(L("Presentation  ·  OSI layer 6 (inside the TCP/IP application layer)",
                         [("Data format", fmt), ("Encryption", enc), ("Compression", "none")]))
        return out

    # ------------------------------------------------------------------ packet builders
    @staticmethod
    def icmp(src_ip, dst_ip, typ, seq, reply=False, info=None):
        names = {8: "8 = Echo Request", 0: "0 = Echo Reply", 11: "11 = Time Exceeded"}
        return {"src_ip": src_ip, "dst_ip": dst_ip, "proto": "icmp", "kind": "icmp", "reply": reply,
                "label": {8: "ICMP Echo Request", 0: "ICMP Echo Reply", 11: "ICMP Time Exceeded"}[typ],
                "info": info or f"{src_ip} -> {dst_ip}", "l4name": "ICMP  ·  Internet layer (L3)",
                "l4": [("Type", names[typ]), ("Code", 0), ("Identifier", 1), ("Sequence number", seq),
                       ("Data", "32 bytes")]}

    @staticmethod
    def udp(src_ip, dst_ip, sport, dport, kind, label, info, app, reply=False):
        return {"src_ip": src_ip, "dst_ip": dst_ip, "proto": "udp", "kind": kind, "label": label, "info": info,
                "reply": reply, "sport": sport, "dport": dport, "l4name": "UDP  ·  Transport layer (L4)",
                "l4": [("Source port", sport), ("Destination port", dport), ("Length", "8-byte header + data"),
                       ("Connection", "none - UDP is connectionless (no handshake)")], "app": app}

    @staticmethod
    def tcp(src_ip, dst_ip, sport, dport, flags, seq, ack, label, info, app=None, reply=False):
        return {"src_ip": src_ip, "dst_ip": dst_ip, "proto": "tcp", "kind": "http" if app else "tcp",
                "label": label, "info": info, "reply": reply, "sport": sport, "dport": dport,
                "l4name": "TCP  ·  Transport layer (L4)",
                "l4": [("Source port", sport), ("Destination port", dport), ("Flags", flags),
                       ("Sequence number", seq), ("Acknowledgement number", ack if ack else "-"),
                       ("Window", 64240)], "app": app}

    def see_ip(self, viewer, target_ip):
        """Address of target as seen by viewer (Internet hosts only see public NAT addresses)."""
        return target_ip

    # ------------------------------------------------------------------ DNS
    def resolve(self, src, name, steps, rng, lines=None):
        name = name.lower().rstrip(".")
        try:
            ip_address(name)
            return name, None
        except ValueError:
            pass
        if self.topo.nodes[src].zone == "internet":
            ip = DNS_OUTSIDE.get(name)
            return (ip, None) if ip else (None, f"Ping request could not find host {name}.")
        c = self.cfg[src]
        if not c["ip"]:
            return None, "no IP address"
        server = c["dns"] or DNS_SERVER
        sport = 49152 + rng.randrange(16000)
        answer = DNS_INSIDE.get(name)
        q = self.udp(c["ip"], server, sport, 53, "dns", "DNS Query", f"What is the IP address of {name}?",
                     ("DNS  ·  Application layer (L7)", [("Question", f"{name}  type A"), ("Transaction ID", hex(rng.randrange(65535)))]))
        r = self.forward(src, q, steps, rng)
        if not r["ok"]:
            return None, f"DNS request timed out ({r['reason']})"
        resp = self.udp(server, c["ip"], 53, sport, "dns", "DNS Response",
                        f"{name} = {answer}" if answer else f"{name}: no such name",
                        ("DNS  ·  Application layer (L7)",
                         [("Answer", f"{name}  A  {answer}" if answer else "NXDOMAIN (name does not exist)"), ("TTL", "3600 s")]),
                        reply=True)
        r2 = self.forward(r["dst"], resp, steps, rng)
        if not r2["ok"]:
            return None, "DNS response lost"
        if not answer:
            return None, f"*** dns.campus.edu can't find {name}: Non-existent domain"
        return answer, None

    # ------------------------------------------------------------------ commands: ping
    def ping(self, src, target, count=4):
        rng = random.Random()
        steps, lines = [], []
        S = self.topo.nodes[src]
        c = self.cfg.get(src)
        if c and S.zone != "internet":
            if not self.connected(src):
                why = self.link_reason(src)
                why = why[0].upper() + why[1:]
                return self._out(["PING: transmit failed. General failure."], steps, f"{S.label}: {why}.", False)
            if not c["ip"] or c["ip"].startswith("169.254"):
                if not c["ip"]:
                    return self._out(["PING: transmit failed. General failure."], steps,
                                     f"{S.label} has no IP address. Run ipconfig /renew to get one from DHCP.", False)
        dst_ip, err = self.resolve(src, target, steps, rng)
        if err:
            return self._out([err if err.startswith(("Ping", "***")) else f"Ping request could not find host {target}. Please check the name and try again."],
                             steps, err, False)
        my_ip = self.host_ip(src)
        name_part = f"{target} [{dst_ip}]" if target != dst_ip else dst_ip
        lines += [f"Pinging {name_part} with 32 bytes of data:", ""]
        if dst_ip == my_ip or dst_ip.startswith("127."):
            lines += [f"Reply from {dst_ip}: bytes=32 time<1ms TTL=128"] * count
            return self._out(lines, steps, "Loopback: the packet never leaves this computer.", True)
        first_steps = len(steps)
        req = self.icmp(my_ip, dst_ip, 8, 1, info=f"Echo request {my_ip} -> {dst_ip}")
        r = self.forward(src, req, steps, rng)
        req_steps = [st for st in steps[first_steps:] if st["kind"] == "icmp"]
        mark = len(steps)
        ok, times, explain = False, [], ""
        if r["ok"]:
            dst = r["dst"]
            reply_dst = req["src_ip"]          # what the destination saw (may be the NAT address)
            rep = self.icmp(self.host_ip(dst) if dst in self.cfg else dst_ip, reply_dst, 0, 1, reply=True,
                            info=f"Echo reply {dst_ip} -> {my_ip}")
            if reply_dst == PAT_ADDR:
                rep["pat_back"] = my_ip
            r2 = self.forward(dst, rep, steps, rng)
            rep_steps = [st for st in steps[mark:] if st["kind"] == "icmp"]
            if r2["ok"]:
                ok = True
                for k in range(2, count + 1):
                    steps.append(self._end_to_end(req_steps, f"ICMP Echo Request {k}/{count}",
                                                  f"Ping {k}: {S.label} -> {self.label(dst)}", k))
                    steps.append(self._end_to_end(rep_steps, f"ICMP Echo Reply {k}/{count}",
                                                  f"Reply {k}: {self.label(dst)} -> {S.label}", k))
                base = r["ms"] + r2["ms"]
                ttl_seen = INIT_TTL.get(self.topo.nodes[dst].kind, 255) - sum(1 for h in r["hops"] if h in ROUTERS)
                if dst == "web" and self.sim.series:
                    base += max(0, self.sim.series[-1]["latency"] - 30) * 0.5
                for i in range(count):
                    extra = (1.5 + rng.random() * 2) if i == 0 and len(steps) - first_steps > 2 else 0
                    times.append(base * (0.85 + 0.3 * rng.random()) + extra)
                    lines.append(f"Reply from {dst_ip}: bytes=32 time{self._fmt(times[-1])} TTL={ttl_seen}")
                routers = [self.label(h) for h in r["hops"] if h in ROUTERS]
                explain = (f"Same network: {S.label} delivered the ping directly through the switch (Layer 2). "
                           "No router was involved." if not routers else
                           f"Different network: the ping went to the default gateway and was routed by "
                           f"{', '.join(routers)}. TTL arrived as {ttl_seen}.")
            else:
                lines += ["Request timed out."] * count
                explain = f"The request arrived but the reply was lost: {r2.get('reason')}"
        else:
            kind = r.get("kind")
            if kind == "arp" and r.get("arp_from") == src:
                lines += [f"Reply from {my_ip}: Destination host unreachable."] * count
            elif kind == "noroute" and r["at"] == "isp":
                lines += ["Reply from 203.0.113.1: Destination net unreachable."] * count
            elif kind in ("noip", "nolink") and r["at"] == src:
                lines += ["PING: transmit failed. General failure."]
            else:
                lines += ["Request timed out."] * count
            explain = f"Failed at {self.label(r['at'])}: {r['reason']}"
        recv = len(times)
        if not (r.get("kind") in ("noip", "nolink") and r.get("at") == src and not ok):
            lines += ["", f"Ping statistics for {dst_ip}:",
                      f"    Packets: Sent = {count}, Received = {recv}, Lost = {count - recv} ({round(100 * (count - recv) / count)}% loss),"]
        metrics = None
        if times:
            t = [round(x) for x in times]
            lines += ["Approximate round trip times in milli-seconds:",
                      f"    Minimum = {min(t)}ms, Maximum = {max(t)}ms, Average = {round(sum(t) / len(t))}ms"]
            jit = sum(abs(times[i] - times[i - 1]) for i in range(1, len(times))) / max(1, len(times) - 1)
            metrics = {"rtt_min": round(min(times), 2), "rtt_avg": round(sum(times) / len(times), 2),
                       "rtt_max": round(max(times), 2), "jitter": round(jit, 2),
                       "one_way": round(sum(times) / len(times) / 2, 2), "hops": len([h for h in r["hops"] if h in ROUTERS])}
        out = self._out(lines, steps, explain, ok)
        out["metrics"] = metrics
        return out

    @staticmethod
    def _end_to_end(segs, label, info, seq):
        """One step that carries a packet over the whole route at once (pings 2, 3, 4 ...)."""
        path = []
        for st in segs:
            p = st["path"]
            path += p if not path else p[1:]
        layers = [dict(L, rows=[[a, (str(seq) if a == "Sequence number" else b)] for a, b in L["rows"]])
                  for L in segs[0]["layers"]] if segs else []
        return {"kind": "icmp", "label": label, "bcast": False, "path": path,
                "tree": [[path[i], path[i + 1], i] for i in range(len(path) - 1)],
                "info": info, "layers": layers, "drop": None,
                "notes": ["Same route as the first ping. Every ARP cache already holds the MAC address it needs, "
                          "so the packet goes straight through without any ARP broadcast."]}

    @staticmethod
    def _fmt(v):
        return "<1ms" if v < 1 else f"={int(round(v))}ms"

    def _out(self, lines, steps, explain, ok):
        return {"lines": lines, "steps": steps, "explain": explain, "ok": ok}

    # ------------------------------------------------------------------ tracert
    def tracert(self, src, target):
        rng = random.Random()
        steps, lines = [], []
        if src in self.cfg and self.topo.nodes[src].zone != "internet" and (not self.cfg[src]["ip"] or not self.connected(src)):
            return self._out(["Unable to contact IP driver. General failure."], steps, "No IP address or no link.", False)
        dst_ip, err = self.resolve(src, target, steps, rng)
        if err:
            return self._out([f"Unable to resolve target system name {target}."], steps, err, False)
        my_ip = self.host_ip(src)
        lines += [f"Tracing route to {target if target == dst_ip else f'{target} [{dst_ip}]'}", "over a maximum of 30 hops:", ""]
        ok = False
        for ttl in range(1, 8):
            sub = []
            probe = self.icmp(my_ip, dst_ip, 8, ttl, info=f"Echo request with TTL={ttl}")
            r = self.forward(src, probe, sub, rng, ttl=ttl)
            steps += sub
            if r["ok"]:
                ms = [r["ms"] * 2 * (0.85 + 0.3 * rng.random()) for _ in range(3)]
                lines.append(f"{ttl:3d}  " + "  ".join(self._tms(m) for m in ms) + f"  {dst_ip}")
                ok = True
                rep = self.icmp(dst_ip, probe["src_ip"], 0, ttl, reply=True)
                if probe["src_ip"] == PAT_ADDR:
                    rep["pat_back"] = my_ip
                self.forward(r["dst"], rep, steps, rng)
                break
            if r.get("kind") == "ttl":
                rt = r["expired_at"]
                ip = self._iface_toward(rt, src)
                te = self.icmp(ip, probe["src_ip"], 11, ttl, reply=True,
                               info=f"TTL expired: {self.label(rt)} tells {my_ip} it dropped the packet")
                if probe["src_ip"] == PAT_ADDR:
                    te["pat_back"] = my_ip
                self.forward(rt, te, steps, rng)
                ms = [r["ms"] * 2 * (0.85 + 0.3 * rng.random()) + 0.5 for _ in range(3)]
                lines.append(f"{ttl:3d}  " + "  ".join(self._tms(m) for m in ms) + f"  {ip}")
                continue
            lines.append(f"{ttl:3d}     *        *        *     Request timed out.")
            lines.append("")
            lines.append(f"Trace stopped: {r['reason']}")
            break
        if ok:
            lines += ["", "Trace complete."]
        return self._out(lines, steps, "Each line is one router: tracert sends packets with TTL 1, 2, 3 ... and every "
                                       "router that drops a packet with TTL 0 answers with ICMP Time Exceeded.", ok)

    @staticmethod
    def _tms(v):
        return f"{'<1':>4} ms" if v < 1 else f"{int(round(v)):>4} ms"

    def _iface_toward(self, rt, src):
        if rt == "r1":
            z = self.topo.nodes[src].zone
            return R1_VLAN_IP.get(ZONE_VLAN.get(z), "10.0.0.2")
        if rt == "fw":
            return "203.0.113.2" if self.topo.nodes[src].zone == "internet" else "10.0.0.1"
        return "203.0.113.1"

    # ------------------------------------------------------------------ nslookup
    def nslookup(self, src, name):
        rng = random.Random()
        steps = []
        c = self.cfg.get(src, {})
        server = c.get("dns") or DNS_SERVER
        lines = ["Server:  dns.campus.edu", f"Address:  {server}", ""]
        ip, err = self.resolve(src, name, steps, rng)
        if err:
            return self._out(lines + [err if err.startswith("***") else f"*** Request to dns.campus.edu timed-out ({err})"],
                             steps, err, False)
        lines += [f"Name:    {name}", f"Address:  {ip}"]
        return self._out(lines, steps, "DNS uses UDP port 53: one question, one answer, no handshake "
                                       "(connectionless - compare with TCP when you open the website).", True)

    # ------------------------------------------------------------------ browser (DNS + TCP + HTTP)
    def browse(self, src, url):
        rng = random.Random()
        steps = []
        host = url.replace("http://", "").replace("https://", "").split("/")[0].strip() or "portal.campus.edu"
        S = self.topo.nodes[src]
        if src in self.cfg and S.zone != "internet" and (not self.cfg[src]["ip"] or not self.connected(src)):
            return {**self._out([], steps, "No network connection.", False), "page": "offline",
                    "error": "ERR_INTERNET_DISCONNECTED"}
        ip, err = self.resolve(src, host, steps, rng)
        if err:
            return {**self._out([], steps, err, False), "page": "error", "error": "DNS_PROBE_FINISHED_NXDOMAIN"}
        my_ip = self.host_ip(src)
        sport = 49152 + rng.randrange(16000)
        isn, sn = rng.randrange(1000, 9000), rng.randrange(1000, 9000)
        syn = self.tcp(my_ip, ip, sport, 80, "SYN", isn, 0, "TCP SYN", "1/3  Client: I want to connect (SYN)")
        r = self.forward(src, syn, steps, rng)
        if not r["ok"]:
            return {**self._out([], steps, f"The SYN never got an answer: {r['reason']}", False), "page": "error",
                    "error": "ERR_CONNECTION_TIMED_OUT", "reason": r["reason"]}
        dst = r["dst"]
        seen_src = syn["src_ip"]
        if dst == "web" and len(self.sim.backlog) >= 250:
            steps.append({"kind": "fail", "label": "Server queue full", "path": [dst],
                          "info": "Web-Server's SYN queue is full (SYN flood) - the new connection is ignored",
                          "notes": ["Every slot in the half-open connection queue is taken by the attacker's SYNs"],
                          "layers": [], "drop": {"at": dst, "reason": "SYN backlog full (denial of service)"}})
            return {**self._out([], steps, "The SYN reached the Web-Server but its connection queue is full of "
                                           "half-open connections from the SYN flood, so it never answers.", False),
                    "page": "error", "error": "ERR_CONNECTION_TIMED_OUT", "reason": "SYN flood: server queue full"}

        def back(pkt):
            if seen_src == PAT_ADDR:
                pkt["pat_back"] = my_ip
            return self.forward(dst, pkt, steps, rng)
        dst_ip_inside = self.host_ip(dst) if dst in self.cfg else ip
        r2 = back(self.tcp(dst_ip_inside, seen_src, 80, sport, "SYN, ACK", sn, isn + 1, "TCP SYN-ACK",
                           "2/3  Server: OK, I am ready (SYN-ACK)", reply=True))
        r3 = self.forward(src, self.tcp(my_ip, ip, sport, 80, "ACK", isn + 1, sn + 1, "TCP ACK",
                                        "3/3  Client: connection established (ACK)"), steps, rng)
        page_bytes = 3683 if dst == "web" else 2210
        r4 = self.forward(src, self.tcp(my_ip, ip, sport, 80, "PSH, ACK", isn + 1, sn + 1, "HTTP GET",
                                        f"GET / HTTP/1.1  Host: {host}",
                                        ("HTTP  ·  Application layer (L7)", [("Request", "GET / HTTP/1.1"), ("Host", host),
                                                                             ("User-Agent", "Mozilla/5.0")])), steps, rng)
        r5 = back(self.tcp(dst_ip_inside, seen_src, 80, sport, "PSH, ACK", sn + 1, isn + 120, "HTTP 200 OK",
                           f"HTTP/1.1 200 OK  ({page_bytes} bytes of HTML)",
                           ("HTTP  ·  Application layer (L7)", [("Status", "200 OK"), ("Content-Type", "text/html"),
                                                                ("Content-Length", page_bytes)]), reply=True))
        r6 = self.forward(src, self.tcp(my_ip, ip, sport, 80, "FIN, ACK", isn + 120, sn + 1 + page_bytes, "TCP FIN",
                                        "Client closes the connection (FIN)"), steps, rng)
        total = sum(x["ms"] for x in (r, r2, r3, r4, r5, r6) if x and x.get("ms"))
        thr = page_bytes * 8 / max(total / 1000, 1e-3) / 1e6
        ok = all(x["ok"] for x in (r2, r3, r4, r5))
        return {**self._out([], steps, "Connection-oriented: TCP opened a connection with a three-way handshake "
                                       "(SYN, SYN-ACK, ACK) before any web data was sent, then closed it with FIN.", ok),
                "page": "portal" if dst == "web" else "internet", "host": host, "ip": ip,
                "stats": {"bytes": page_bytes, "ms": round(total, 1), "mbps": round(thr, 2)}}

    # ------------------------------------------------------------------ DHCP
    def _free_ip(self, h, zone):
        v = ZONE_VLAN[zone]
        used = {c["ip"] for c in self.cfg.values() if c["ip"]} | set(self.bindings)
        prev = self.last_ip.get(h)
        if prev and prev not in used and ip_address(prev) in ip_network(f"192.168.{v}.0/24"):
            return prev
        for i in range(POOL_FIRST, POOL_LAST + 1):
            cand = f"192.168.{v}.{i}"
            if cand not in used:
                return cand
        return None

    def _dhcp_msg(self, kind, src, path_from, path_to, info, rows, bcast, l2dst, l3src, l3dst, sport, dport, steps, tree=None):
        topo = self.topo
        smac = node_mac(topo, src) if src in self.cfg else mac("r1", "G0/1", "router")
        vlan = ZONE_VLAN.get(topo.nodes[path_to if src == "r1" else src].zone)
        path = self.l2(path_from, path_to) or []
        notes = []
        self.learn(path, smac, vlan, notes)
        steps.append({"kind": "dhcp", "label": kind, "bcast": bcast, "path": path,
                      "tree": tree or [[path[i], path[i + 1], i] for i in range(len(path) - 1)],
                      "info": info, "notes": notes, "drop": None,
                      "layers": [L("Ethernet II  ·  Network Access layer (L2)",
                                   [("Destination MAC", l2dst), ("Source MAC", smac), ("EtherType", "0x0800 IPv4")]),
                                 L("IPv4  ·  Internet layer (L3)",
                                   [("Source IP", l3src), ("Destination IP", l3dst), ("Protocol", "17 (UDP)")]),
                                 L("UDP  ·  Transport layer (L4)", [("Source port", sport), ("Destination port", dport)]),
                                 *self.session_presentation({"proto": "udp", "src_ip": l3src, "dst_ip": l3dst,
                                                             "sport": sport, "dport": dport, "app": True}),
                                 L("DHCP  ·  Application layer (L7)", rows)]})

    def renew(self, h):
        steps, lines = [], []
        c = self.cfg[h]
        n = self.topo.nodes[h]
        if c["mode"] != "dhcp":
            return self._out(["", "Windows IP Configuration", "",
                              "The operation failed as no adapter is in the state permissible for this operation.",
                              "(This computer uses a static IP address - switch it to DHCP first.)"], steps,
                             "Static addressing: DHCP is not used.", False)
        cmac = node_mac(self.topo, h)
        dom = self.domain_of(h)
        tree = self.flood_tree(h, dom)
        reach = self.connected(h) and self.l2(h, "r1")
        xid = hex(random.randrange(16 ** 7, 16 ** 8))
        self._dhcp_msg("DHCP Discover", h, h, "r1" if reach else h,
                       "Is there a DHCP server? I need an IP address (broadcast)",
                       [("Message type", "1 DHCPDISCOVER"), ("Transaction ID", xid), ("Client MAC", cmac),
                        ("Requested", "IP address, subnet mask, router, DNS server")],
                       True, BCAST, "0.0.0.0", "255.255.255.255", 68, 67, steps, tree)
        if not reach:
            steps[-1]["drop"] = {"at": h, "reason": "No DHCP server answered (no working link)"}
            ap = f"169.254.{random.randrange(1, 254)}.{random.randrange(1, 254)}"
            steps[-1]["assign"] = {"dev": h, "ip": ap}
            c.update(ip=ap, mask="255.255.0.0", gw="", dns="", lease=None)
            self.topo.nodes[h].ip = ap
            self.topo.reindex()
            lines += ["", "Windows IP Configuration", "",
                      f"An error occurred while renewing interface {'Wi-Fi' if h in WIRELESS else 'Ethernet'} : "
                      "unable to contact your DHCP server. Request has timed out.", "",
                      f"   Autoconfiguration IPv4 Address. . : {ap}", "   Subnet Mask . . . . . . . . . . . : 255.255.0.0"]
            return self._out(lines, steps, "No DHCP server could be reached, so Windows gave itself an APIPA "
                                           "address (169.254.x.x). It can only talk to other APIPA hosts.", False)
        zone = n.zone
        new = self._free_ip(h, zone)
        v = ZONE_VLAN[zone]
        gw = R1_VLAN_IP[v]
        pool, hours = DHCP_ZONES[zone]
        common = [("Your IP (yiaddr)", new), ("Subnet mask", "255.255.255.0"), ("Router (gateway)", gw),
                  ("DNS server", DNS_SERVER), ("Lease time", f"{hours} hours"), ("DHCP server", gw)]
        self._dhcp_msg("DHCP Offer", "r1", "r1", h, f"R1-CORE (pool {pool}) offers {new}",
                       [("Message type", "2 DHCPOFFER"), ("Transaction ID", xid)] + common,
                       False, cmac, gw, new, 67, 68, steps)
        self._dhcp_msg("DHCP Request", h, h, "r1", f"I would like {new}, please (broadcast, so other servers know)",
                       [("Message type", "3 DHCPREQUEST"), ("Transaction ID", xid), ("Requested IP", new),
                        ("Server identifier", gw)], True, BCAST, "0.0.0.0", "255.255.255.255", 68, 67, steps, tree)
        self._dhcp_msg("DHCP Ack", "r1", "r1", h, f"{new} is yours for {hours} hours",
                       [("Message type", "5 DHCPACK"), ("Transaction ID", xid)] + common,
                       False, cmac, gw, new, 67, 68, steps)
        steps[-1]["assign"] = {"dev": h, "ip": new}
        old = c["ip"]
        if old in self.bindings:
            del self.bindings[old]
        c.update(ip=new, mask="255.255.255.0", gw=gw, dns=DNS_SERVER, lease=time.time())
        self.bindings[new] = {"host": h, "mac": cmac, "since": time.time()}
        self.last_ip[h] = new
        n.ip, n.gw = new, gw
        self.topo.reindex()
        lines += ["", "Windows IP Configuration", "",
                  f"{'Wireless LAN adapter Wi-Fi' if h in WIRELESS else 'Ethernet adapter Ethernet'}:", "",
                  "   Connection-specific DNS Suffix  . : campus.edu",
                  f"   IPv4 Address. . . . . . . . . . . : {new}",
                  "   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
                  f"   Default Gateway . . . . . . . . . : {gw}"]
        return self._out(lines, steps, "DHCP in four messages - Discover, Offer, Request, Acknowledge (DORA). "
                                       "Discover and Request are broadcasts because the PC has no address yet.", True)

    def release(self, h):
        c = self.cfg[h]
        steps = []
        if c["mode"] != "dhcp" or not c["ip"] or c["ip"].startswith("169.254"):
            if c["ip"].startswith("169.254") if c["ip"] else False:
                c.update(ip="", gw="", dns="", mask="255.255.255.0")
                self.topo.nodes[h].ip = ""
                self.topo.reindex()
            return self._out(["", "Windows IP Configuration", "",
                              "The operation failed as no adapter is in the state permissible for this operation."],
                             steps, "Nothing to release.", False)
        if self.connected(h) and self.l2(h, "r1"):
            self._dhcp_msg("DHCP Release", h, h, "r1", f"I no longer need {c['ip']}",
                           [("Message type", "7 DHCPRELEASE"), ("Client IP", c["ip"])], False,
                           mac("r1", "G0/1", "router"), c["ip"], c["gw"], 68, 67, steps)
        self.bindings.pop(c["ip"], None)
        c.update(ip="", gw="", dns="", lease=None)
        self.topo.nodes[h].ip = ""
        self.topo.reindex()
        if steps:
            steps[-1]["assign"] = {"dev": h, "ip": ""}
        return self._out(["", "Windows IP Configuration", "",
                          f"{'Wireless LAN adapter Wi-Fi' if h in WIRELESS else 'Ethernet adapter Ethernet'}:", "",
                          "   IPv4 Address. . . . . . . . . . . : 0.0.0.0", "   Subnet Mask . . . . . . . . . . . : 0.0.0.0",
                          "   Default Gateway . . . . . . . . . :"],
                         steps, "The address went back to the DHCP pool. Without an IP address the PC cannot "
                                "send IP packets - try ping now.", True)

    def power_on(self):
        """Every DHCP client starts with no address and asks for one, one after the other."""
        clients = [h for h, c in self.cfg.items() if c["mode"] == "dhcp" and self.topo.nodes[h].zone in DHCP_ZONES
                   and h not in self.topo.unplugged]
        for h in clients:
            c = self.cfg[h]
            self.bindings.pop(c["ip"], None)
            self.last_ip[h] = c["ip"] or self.last_ip.get(h)
            c.update(ip="", gw="", dns="", lease=None)
            self.topo.nodes[h].ip = ""
            self.arp[h] = {}
        self.topo.reindex()
        steps, got = [], []
        for h in clients:
            r = self.renew(h)
            steps += r["steps"]
            got.append(f"{self.label(h)}: {self.cfg[h]['ip'] or 'no address'}")
        return {"lines": got, "steps": steps, "ok": True, "clients": clients,
                "explain": f"R1-CORE's DHCP server gave addresses to {len(clients)} devices, one DORA exchange each."}

    # ------------------------------------------------------------------ static configuration
    def set_static(self, h, ip, mask, gw, dns):
        steps = []
        try:
            ip_address(ip)
            if gw:
                ip_address(gw)
            if dns:
                ip_address(dns)
        except ValueError:
            return self._out([], steps, "That is not a valid IPv4 address (four numbers 0-255 separated by dots).", False)
        if not _mask_ok(mask):
            return self._out([], steps, "Invalid subnet mask (it must be ones followed by zeros, e.g. 255.255.255.0).", False)
        net = _net(ip, mask)
        a = ip_address(ip)
        if a == net.network_address or a == net.broadcast_address:
            return self._out([], steps, f"{ip} is the network or broadcast address of {net} - it cannot be given to a host.", False)
        # duplicate address detection: gratuitous ARP
        owner = next((x for x, cc in self.cfg.items() if x != h and cc["ip"] == ip), None)
        if owner is None and ip in (*R1_VLAN_IP.values(), "10.0.0.1", "10.0.0.2"):
            owner = "r1"
        dom = self.domain_of(h)
        tree = self.flood_tree(h, dom)
        steps.append({"kind": "arp", "label": "Gratuitous ARP", "bcast": True, "tree": tree, "path": [],
                      "info": f"Is anyone already using {ip}?",
                      "layers": [L("ARP  ·  Network Access layer (L2)",
                                   [("Operation", "1 = Request (gratuitous)"), ("Sender IP", ip), ("Target IP", ip)])],
                      "notes": ["Windows checks that nobody else has the address before using it"], "drop": None})
        same_dom = owner and (owner == "r1" or self.domain_of(owner) == dom)
        if owner and same_dom:
            steps[-1]["notes"].append(f"{self.label(owner)} answers: the address is taken!")
            return self._out([], steps, f"Windows has detected an IP address conflict: {ip} is already used by "
                                        f"{self.label(owner)}. The address was not applied.", False)
        warn = ""
        if gw and ip_address(gw) not in net:
            warn = (f" Warning: the default gateway {gw} is not on the same network segment ({net}) - "
                    "this computer will not reach other networks.")
        old = self.cfg[h]["ip"]
        self.bindings.pop(old, None)
        self.cfg[h].update(mode="static", ip=ip, mask=mask, gw=gw, dns=dns, lease=None)
        n = self.topo.nodes[h]
        n.ip, n.gw = ip, gw
        self.topo.reindex()
        steps[-1]["assign"] = {"dev": h, "ip": ip}
        return self._out([], steps, f"Static address {ip}/{net.prefixlen} applied.{warn}", True)

    def set_dhcp(self, h):
        self.cfg[h]["mode"] = "dhcp"
        return self.renew(h)

    # ------------------------------------------------------------------ plug / unplug
    def plug(self, h, plugged=True):
        topo = self.topo
        sw = next(x for x in topo.adj[h] if x in SWITCHES)
        topo.links[lkey(sw, h)]["cut"] = not plugged
        topo._path_cache = {}
        if plugged:
            topo.unplugged.discard(h)
            res = self.renew(h)
            res["explain"] = ("Cable plugged in: the link light turns green and the PC immediately asks for an "
                              "address with DHCP. " + res["explain"])
            return res
        topo.unplugged.add(h)
        return self._out(["Media disconnected."], [], "Cable unplugged: the link is down.", True)

    # ------------------------------------------------------------------ device views
    def ipconfig(self, h, all_=False):
        c = self.cfg[h]
        n = self.topo.nodes[h]
        wifi = h in WIRELESS
        name = "Wireless LAN adapter Wi-Fi" if wifi else "Ethernet adapter Ethernet"
        lines = ["", "Windows IP Configuration", ""]
        if all_:
            lines += [f"   Host Name . . . . . . . . . . . . : {n.label}", "   Primary Dns Suffix  . . . . . . . : campus.edu", ""]
        lines += [f"{name}:", ""]
        if not self.connected(h):
            lines += ["   Media State . . . . . . . . . . . : Media disconnected"]
            return lines
        lines += ["   Connection-specific DNS Suffix  . : campus.edu"]
        if all_:
            lines += [f"   Physical Address. . . . . . . . . : {node_mac(self.topo, h).replace(':', '-').upper()}",
                      f"   DHCP Enabled. . . . . . . . . . . : {'Yes' if c['mode'] == 'dhcp' else 'No'}"]
        if c["ip"].startswith("169.254") if c["ip"] else False:
            lines += [f"   Autoconfiguration IPv4 Address. . : {c['ip']}", f"   Subnet Mask . . . . . . . . . . . : {c['mask']}",
                      "   Default Gateway . . . . . . . . . :"]
            return lines
        lines += [f"   IPv4 Address. . . . . . . . . . . : {c['ip'] or '0.0.0.0'}",
                  f"   Subnet Mask . . . . . . . . . . . : {c['mask'] if c['ip'] else '0.0.0.0'}",
                  f"   Default Gateway . . . . . . . . . : {c['gw']}"]
        if all_:
            if c["mode"] == "dhcp" and c["ip"]:
                hours = DHCP_ZONES.get(n.zone, ("", 24))[1]
                lines += [f"   DHCP Server . . . . . . . . . . . : {c['gw']}",
                          f"   Lease Obtained. . . . . . . . . . : {time.strftime('%A, %d %B %Y %H:%M:%S', time.localtime(c['lease'] or time.time()))}",
                          f"   Lease Expires . . . . . . . . . . : {time.strftime('%A, %d %B %Y %H:%M:%S', time.localtime((c['lease'] or time.time()) + hours * 3600))}"]
            lines += [f"   DNS Servers . . . . . . . . . . . : {c['dns']}"]
        return lines

    def arp_table(self, dev):
        rows = []
        for ip, (m, t, kind) in sorted(self.arp[dev].items()):
            if self.arp_get(dev, ip):
                rows.append((ip, m, kind))
        return rows

    def host_arp(self, h):
        c = self.cfg[h]
        rows = self.arp_table(h)
        if not c["ip"]:
            return ["No ARP Entries Found."]
        lines = ["", f"Interface: {c['ip']} --- 0x5", "  Internet Address      Physical Address      Type"]
        for ip, m, kind in rows:
            lines.append(f"  {ip:<22}{m.replace(':', '-'):<22}{kind}")
        net = _net(c["ip"], c["mask"])
        lines.append(f"  {str(net.broadcast_address):<22}{'ff-ff-ff-ff-ff-ff':<22}static")
        if not rows:
            lines.append("  (no dynamic entries yet - ping something and look again)")
        return lines

    def switch_mac(self, sw):
        lines = [f"{self.label(sw)}#show mac address-table", "          Mac Address Table", "-------------------------------------------",
                 "Vlan    Mac Address       Type        Ports", "----    -----------       --------    -----"]
        rows = sorted(self.mac[sw].items(), key=lambda kv: (kv[1][1] or 0, kv[1][0]))
        for m, (port, vlan, t) in rows:
            lines.append(f"{str(vlan or 1):<8}{cisco_mac(m):<18}DYNAMIC     {port}")
        lines.append(f"Total Mac Addresses for this criterion: {len(rows)}")
        if not rows:
            lines.append("(empty - switches learn source MAC addresses as frames arrive; ping across this switch)")
        return lines

    def router_arp(self, dev):
        lines = [f"{self.label(dev)}#show ip arp",
                 "Protocol  Address          Age (min)  Hardware Addr   Type   Interface"]
        for ip, m, kind in self.arp_table(dev):
            iface = "Gi0/0" if ip.startswith("10.") else next((f"Gi0/1.{v}" for v in VLAN_ZONES
                                                                 if ip.startswith(f"192.168.{v}.")), "Gi0/0")
            lines.append(f"Internet  {ip:<17}{'-' if kind == 'static' else '0':<11}{cisco_mac(m):<16}ARPA   {iface}")
        for v, ip in R1_VLAN_IP.items():
            if dev == "r1":
                lines.append(f"Internet  {ip:<17}{'-':<11}{cisco_mac(mac('r1', 'G0/1', 'router')):<16}ARPA   Gi0/1.{v}")
        return lines

    def dhcp_bindings(self):
        lines = ["R1-CORE#show ip dhcp binding", "Bindings from all pools not associated with VRF:",
                 "IP address       Client-ID/Hardware address   Lease expiration        Type       State      Interface"]
        for ip, b in sorted(self.bindings.items(), key=lambda kv: ip_address(kv[0])):
            zone = self.topo.nodes[b["host"]].zone
            hours = DHCP_ZONES.get(zone, ("", 24))[1]
            exp = time.strftime("%b %d %Y %I:%M %p", time.localtime(b["since"] + hours * 3600))
            lines.append(f"{ip:<17}{('01' + b['mac'].replace(':', '')):<29}{exp:<24}Automatic  Active     Gi0/1.{ZONE_VLAN[zone]}")
        return lines

    def running_config(self, dev):
        if dev == "r1":
            out = ["R1-CORE#show running-config", "hostname R1-CORE", "!",
                   "interface GigabitEthernet0/0", " description link to FW-EDGE", " ip address 10.0.0.2 255.255.255.252", "!"]
            for v in VLAN_ZONES:
                out += [f"interface GigabitEthernet0/1.{v}", f" encapsulation dot1Q {v}",
                        f" ip address 192.168.{v}.1 255.255.255.0", " ip access-group CAMPUS_EDGE in", "!"]
            for z, (pool, hours) in DHCP_ZONES.items():
                v = ZONE_VLAN[z]
                out += [f"ip dhcp excluded-address 192.168.{v}.1 192.168.{v}.20", f"ip dhcp pool {pool}",
                        f" network 192.168.{v}.0 255.255.255.0", f" default-router 192.168.{v}.1",
                        f" dns-server {DNS_SERVER}", f" lease 0 {hours}" if hours < 24 else " lease 1", "!"]
            out += ["ip route 0.0.0.0 0.0.0.0 10.0.0.1", "!", "ip access-list extended CAMPUS_EDGE"]
            out += [f" {r.cisco()}" for r in self.fw.rules]
            return out + ["!", "end"]
        if dev in SWITCHES:
            n = self.topo.nodes[dev]
            out = [f"{n.label}#show running-config", f"hostname {n.label}", "!"]
            if dev == "core_sw":
                out += ["spanning-tree vlan 10,20,30,40 root primary", "!"]
            for nxt in self.topo.adj[dev]:
                l = self.topo.link(dev, nxt)
                port = l["port"][dev]
                out.append(f"interface {port}")
                out.append(f" description to {self.label(nxt)}")
                if l["kind"] in ("trunk", "backup"):
                    out += [" switchport mode trunk", " switchport trunk allowed vlan 10,20,30,40"]
                elif l["kind"] == "wifi":
                    out += [" ssid CAMPUS-GUEST  (WPA2-PSK)", " bridge-group 30 port-protected"]
                else:
                    v = ZONE_VLAN.get(n.zone)
                    out += [" switchport mode access", f" switchport access vlan {v}", " spanning-tree portfast"]
                out.append("!")
            return out + ["end"]
        return ["% No configuration to show"]

    # ------------------------------------------------------------------ command line
    HOST_HELP = ["Commands you can type:",
                 "  ipconfig            show this computer's IP address, mask and gateway",
                 "  ipconfig /all       ... plus MAC address, DHCP server and lease",
                 "  ipconfig /release   give the DHCP address back",
                 "  ipconfig /renew     get an address from DHCP (watch Discover-Offer-Request-Ack)",
                 "  ping <ip | name>    test reachability, e.g.  ping 192.168.10.22   ping portal.campus.edu",
                 "  tracert <ip | name> list every router on the way, e.g.  tracert google.com",
                 "  nslookup <name>     ask the DNS server for an address",
                 "  arp -a              show the ARP cache (IP -> MAC)      arp -d  clears it",
                 "  getmac / hostname   this computer's MAC address / name",
                 "  cls                 clear the screen"]
    CLI_HELP = ["  show ip route               routing table",
                "  show ip arp                 ARP table",
                "  show ip dhcp binding        addresses handed out by DHCP (R1-CORE)",
                "  show access-lists           firewall rules with hit counters",
                "  show ip interface brief     interfaces and addresses",
                "  show mac address-table      learned MAC addresses (switches)",
                "  show vlan brief             VLANs and ports (switches)",
                "  show spanning-tree          STP state of the backup link (switches)",
                "  show xlate                  NAT translations (FW-EDGE)",
                "  show running-config         the device's configuration",
                "  ping <ip>                   Cisco ping (the first '.' is ARP!)"]

    def sync(self):
        """Keep Internet hosts in step with the simulator (the hacker can change IP)."""
        for h in ("inet_srv", "inet_users", "hacker"):
            self.cfg[h]["ip"] = self.topo.nodes[h].ip

    def exec(self, dev, line):
        self.sync()
        line = line.strip()
        if not line:
            return self._out([], [], "", True)
        n = self.topo.nodes[dev]
        low = line.lower()
        words = low.split()
        if n.is_host:
            if words[0] in ("help", "?", "/?"):
                return self._out(self.HOST_HELP, [], "", True)
            if words[0] == "ipconfig":
                arg = words[1] if len(words) > 1 else ""
                if arg == "/release":
                    return self.release(dev)
                if arg == "/renew":
                    return self.renew(dev)
                return self._out(self.ipconfig(dev, arg == "/all"), [], "", True)
            if words[0] == "ping":
                count, args = 4, words[1:]
                if "-n" in args:
                    i = args.index("-n")
                    try:
                        count = max(1, min(10, int(args[i + 1])))
                    except (IndexError, ValueError):
                        pass
                    args = args[:i] + args[i + 2:]
                if not args:
                    return self._out(["Usage: ping [-n count] target_name"], [], "", False)
                return self.ping(dev, args[0], count)
            if words[0] in ("tracert", "traceroute"):
                if len(words) < 2:
                    return self._out(["Usage: tracert target_name"], [], "", False)
                return self.tracert(dev, words[1])
            if words[0] == "nslookup":
                if len(words) < 2:
                    return self._out(["Usage: nslookup name"], [], "", False)
                return self.nslookup(dev, words[1])
            if words[0] == "arp":
                if len(words) > 1 and words[1] == "-d":
                    self.arp[dev] = {k: v for k, v in self.arp[dev].items() if v[2] == "static"}
                    return self._out(["The ARP cache was cleared."], [], "", True)
                return self._out(self.host_arp(dev), [], "", True)
            if words[0] == "getmac":
                return self._out(["", "Physical Address    Transport Name", "=================== ==========",
                                  f"{node_mac(self.topo, dev).replace(':', '-').upper()}   \\Device\\Tcpip"], [], "", True)
            if words[0] == "hostname":
                return self._out([n.label], [], "", True)
            return self._out([f"'{words[0]}' is not recognized as an internal or external command,",
                              "operable program or batch file.  (type help for the list)"], [], "", False)
        # ---------------- Cisco-style CLI
        if words[0] in ("help", "?"):
            return self._out(self.CLI_HELP, [], "", True)
        if words[0] == "ping" and dev in ROUTERS:
            return self.cisco_ping(dev, words[1] if len(words) > 1 else "")
        if words[0] not in ("show", "sh", "sho"):
            return self._out([line, "% Invalid input detected at '^' marker.  (try: show ?)"], [], "", False)
        rest = " ".join(words[1:])

        def is_(*opts):
            return any(all(a.startswith(b) or b.startswith(a) for a, b in zip(rest.split(), o.split()))
                       and len(rest.split()) == len(o.split()) for o in opts)
        import netops
        if is_("ip route", "route"):
            return self._out(netops.show_ip_route(self.sim, dev).split("\n"), [], "", True)
        if is_("ip arp", "arp"):
            if dev in ROUTERS:
                return self._out(self.router_arp(dev), [], "", True)
        if is_("ip dhcp binding") and dev == "r1":
            return self._out(self.dhcp_bindings(), [], "", True)
        if is_("access-lists", "ip access-lists") and dev == "r1":
            out = ["Extended IP access list CAMPUS_EDGE"]
            out += [f"    {r.cisco()}{f'  ({r.hits} matches)' if r.hits else ''}" + ("   <- written by the AI" if r.origin == "AI" else "")
                    for r in self.fw.rules]
            return self._out(out, [], "", True)
        if is_("mac address-table") and dev in SWITCHES:
            return self._out(self.switch_mac(dev), [], "", True)
        if is_("xlate", "nat") and dev == "fw":
            out = netops.show_xlate(self.sim, dev).split("\n")
            return self._out(out, [], "", True)
        if is_("dot11 associations") and dev == "guest_ap":
            return self._out(netops.show_dot11(self.sim).split("\n"), [], "", True)
        if is_("vlan brief", "vlan") and dev in SWITCHES:
            out = ["VLAN Name                             Status    Ports", "---- -------------------------------- --------- -------------------------------"]
            for v, z in VLAN_ZONES.items():
                ports = [self.topo.link(dev, x)["port"][dev] for x in self.topo.adj[dev]
                         if self.topo.nodes[x].is_host and self.topo.nodes[x].zone == z]
                if ports or dev == "core_sw":
                    out.append(f"{v:<5}{ZONES[z]['name'].split(' - ')[-1]:<33}active    {', '.join(ports) or '(trunks only)'}")
            return self._out(out, [], "", True)
        if is_("spanning-tree") and dev in SWITCHES:
            out = [f"{self.label(dev)}#show spanning-tree", "VLAN0010-0040", "  Root ID    CORE-SW (priority 24586)", ""]
            for k, st in self.topo.stp.items():
                l = self.topo.links[k]
                if dev in (l["a"], l["b"]):
                    out.append(f"Interface {l['port'][dev]} (backup to {self.label(l['b'] if l['a'] == dev else l['a'])}): {st['state'].upper()}")
            for nxt in self.topo.adj[dev]:
                l = self.topo.link(dev, nxt)
                if l["kind"] != "backup":
                    out.append(f"Interface {l['port'][dev]:<12} {'Root FWD' if nxt == 'core_sw' else 'Desg FWD'}  {'(down)' if l['cut'] else ''}")
            return self._out(out, [], "", True)
        if is_("ip interface brief", "interfaces"):
            out = ["Interface              IP-Address      OK? Method Status                Protocol"]
            if dev == "r1":
                rows = [("GigabitEthernet0/0", "10.0.0.2", "fw")] + [(f"GigabitEthernet0/1.{v}", R1_VLAN_IP[v], "core_sw") for v in VLAN_ZONES]
            elif dev == "fw":
                rows = [("outside", "203.0.113.2", "isp"), ("inside", "10.0.0.1", "r1")]
            elif dev == "isp":
                rows = [("GigabitEthernet0/0", "203.0.113.1", "fw")]
            else:
                rows = [(self.topo.link(dev, x)["port"][dev], "unassigned", x) for x in self.topo.adj[dev]]
            for name, ip, nb in rows:
                up = self.topo.usable(dev, nb)
                out.append(f"{name:<23}{ip:<16}YES manual {'up' if up else 'down':<22}{'up' if up else 'down'}")
            return self._out(out, [], "", True)
        if is_("running-config", "run"):
            return self._out(self.running_config(dev), [], "", True)
        return self._out([f"% '{rest}' is not available on {n.label}. Type ? for the list."], [], "", False)

    def cisco_ping(self, dev, target):
        rng = random.Random()
        steps = []
        if not target:
            return self._out(["% Incomplete command."], steps, "", False)
        try:
            ip_address(target)
        except ValueError:
            return self._out(["% Unrecognized host or address."], steps, "", False)
        src_ip = {"r1": "10.0.0.2", "fw": "10.0.0.1", "isp": "203.0.113.1"}[dev]
        nh, dom, _ = self.next_hop(dev, target, dev)
        if dom and dom[0] == "vlan":
            src_ip = R1_VLAN_IP[ZONE_VLAN[dom[1]]]
        had_arp = bool(nh and self.arp_get(dev, nh))
        req = self.icmp(src_ip, target, 8, 1)
        r = self.forward(dev, req, steps, rng, ttl=255)
        marks, ok = "", False
        if r["ok"]:
            rep = self.icmp(target, src_ip, 0, 1, reply=True)
            r2 = self.forward(r["dst"], rep, steps, rng)
            ok = r2["ok"]
        if ok:
            marks = ("!!!!!" if had_arp else ".!!!!")
            rtt = max(1, round(2 * r["ms"]))
            tail = f"Success rate is {100 if had_arp else 80} percent ({5 if had_arp else 4}/5), round-trip min/avg/max = {rtt}/{rtt + 1}/{rtt + 2} ms"
        else:
            marks, tail = ".....", "Success rate is 0 percent (0/5)"
        lines = ["Type escape sequence to abort.", f"Sending 5, 100-byte ICMP Echos to {target}, timeout is 2 seconds:", marks, tail]
        return self._out(lines, steps, "The first '.' means the first ping was lost while the router was doing ARP "
                                       "- typical on a real Cisco router." if marks == ".!!!!" else "", ok)

    # ------------------------------------------------------------------ summary for the dashboard
    def device_info(self, dev):
        n = self.topo.nodes[dev]
        info = {"id": dev, "label": n.label, "kind": n.kind, "zone": n.zone, "role": n.role,
                "mac": node_mac(self.topo, dev), "is_host": n.is_host, "ifaces": n.ifaces,
                "vlan": ZONE_VLAN.get(n.zone), "services": n.services,
                "connected": self.connected(dev) if n.is_host else True,
                "unplugged": dev in self.topo.unplugged}
        if dev in self.cfg:
            info["cfg"] = dict(self.cfg[dev])
        return info

    def state(self):
        return {"cfg": {h: {"ip": c["ip"], "mode": c["mode"], "mask": c["mask"], "gw": c["gw"]}
                        for h, c in self.cfg.items()},
                "unplugged": sorted(self.topo.unplugged),
                "bindings": len(self.bindings)}
