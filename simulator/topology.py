"""
topology.py - The campus network, built from scratch in Python.

Every device is a Node with an IP address, a role and a position on the
dashboard map. Every cable is a Link. Paths between devices are found with
Breadth-First Search (BFS), the same idea a router uses to reach a network
through its neighbours.

          Internet-Server   Internet-Users   Remote-Hacker
                     \\            |            /
                         ISP-Router (internet)
                                |
                         FW-EDGE (firewall)
                                |
                         R1-CORE (router, inter-VLAN routing + ACLs + AI sensor)
                                |
                         CORE-SW (core switch)
             /             |              |              \\
        STAFF-SW ==== SERVER-SW       GUEST-AP        FINANCE-SW
        VLAN 10   ^   VLAN 20         VLAN 30         VLAN 40
                  |
      backup cable (blocked by Spanning Tree until a trunk fails)
"""
from collections import deque
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network


@dataclass
class Node:
    id: str
    label: str
    kind: str            # pc, laptop, phone, tablet, server, switch, router, firewall, ap, cloud
    ip: str = ""
    zone: str = ""       # internet / edge / core / staff / servers / guest / finance
    x: float = 0         # position on the dashboard map (0-1000, 0-620)
    y: float = 0
    services: dict = field(default_factory=dict)   # open ports on servers: {port: name}
    gw: str = ""         # default gateway (the router interface this device sends to)
    role: str = ""       # one-line description shown in the dashboard
    ifaces: list = field(default_factory=list)     # interface list for routers / firewall / switches

    @property
    def is_host(self):
        return self.kind not in ("switch", "router", "firewall", "ap")


ZONES = {
    "internet": {"name": "Internet", "subnet": None, "vlan": None},
    "staff":    {"name": "VLAN 10 - Staff", "subnet": "192.168.10.0/24", "vlan": 10},
    "servers":  {"name": "VLAN 20 - Server Room", "subnet": "192.168.20.0/24", "vlan": 20},
    "guest":    {"name": "VLAN 30 - Guest Wi-Fi", "subnet": "192.168.30.0/24", "vlan": 30},
    "finance":  {"name": "VLAN 40 - Finance", "subnet": "192.168.40.0/24", "vlan": 40},
}

GW = {"staff": "192.168.10.1", "servers": "192.168.20.1", "guest": "192.168.30.1",
      "finance": "192.168.40.1", "internet": "203.0.113.1"}


def _host(id, label, kind, ip, zone, x, y, role, services=None):
    return Node(id, label, kind, ip, zone, x, y, services or {}, GW[zone], role)


NODES = [
    # ---------------- Internet ----------------
    _host("inet_srv", "Internet-Server", "server", "8.8.8.8", "internet", 120, 75,
          "Public web/DNS server on the Internet", {80: "http", 53: "domain_u"}),
    _host("inet_users", "Internet-Users", "cloud", "198.51.100.25", "internet", 370, 75,
          "Students and visitors browsing the campus website from home"),
    _host("hacker", "Remote-Hacker", "hacker", "203.0.113.66", "internet", 950, 75,
          "Attacker somewhere on the Internet"),
    Node("isp", "ISP-Router", "router", "203.0.113.1", "internet", 650, 75, gw="-",
         role="Internet Service Provider router: connects the campus to the Internet",
         ifaces=["G0/0  203.0.113.1/24  (to FW-EDGE)", "G0/1  to Internet"]),
    # ---------------- Edge / core ----------------
    Node("fw", "FW-EDGE", "firewall", "203.0.113.2", "edge", 650, 160, gw="203.0.113.1",
         role="Edge firewall: outside = Internet, inside = campus (security levels 0 / 100, NAT)",
         ifaces=["outside  203.0.113.2/24", "inside   10.0.0.1/30"]),
    Node("r1", "R1-CORE", "router", "10.0.0.2", "core", 650, 245, gw="10.0.0.1",
         role="Core router: inter-VLAN routing (router-on-a-stick), ACL firewall CAMPUS_EDGE, AI sensor",
         ifaces=["G0/0     10.0.0.2/30  (to FW)", "G0/1.10  192.168.10.1/24", "G0/1.20  192.168.20.1/24",
                 "G0/1.30  192.168.30.1/24", "G0/1.40  192.168.40.1/24"]),
    Node("core_sw", "CORE-SW", "switch", "", "core", 650, 325, gw="-",
         role="Core switch: 802.1Q trunk to R1 carrying VLANs 10, 20, 30, 40",
         ifaces=["G0/1  trunk to R1 (VLAN 10-40)", "F0/1-4  trunks to access switches"]),
    # ---------------- Access layer ----------------
    Node("staff_sw", "STAFF-SW", "switch", "", "staff", 178, 425, gw="-",
         role="Access switch, VLAN 10", ifaces=["access VLAN 10", "trunk to CORE-SW"]),
    Node("srv_sw", "SERVER-SW", "switch", "", "servers", 562, 425, gw="-",
         role="Access switch, VLAN 20", ifaces=["access VLAN 20", "trunk to CORE-SW"]),
    Node("guest_ap", "GUEST-AP", "ap", "", "guest", 900, 425, gw="-",
         role="Wi-Fi access point, SSID CAMPUS-GUEST (WPA2), VLAN 30",
         ifaces=["SSID CAMPUS-GUEST", "VLAN 30", "trunk to CORE-SW"]),
    Node("fin_sw", "FINANCE-SW", "switch", "", "finance", 1190, 425, gw="-",
         role="Access switch, VLAN 40", ifaces=["access VLAN 40", "trunk to CORE-SW"]),
    # ---------------- VLAN 10 Staff ----------------
    _host("staff1", "Staff-PC1", "pc", "192.168.10.21", "staff", 40, 540, "Staff desktop (IT department)"),
    _host("staff2", "Staff-PC2", "pc", "192.168.10.22", "staff", 132, 540, "Staff desktop"),
    _host("staff3", "Staff-Laptop", "laptop", "192.168.10.23", "staff", 224, 540, "Staff laptop"),
    _host("intern", "Intern-PC", "pc", "", "staff", 316, 540, "New intern's PC - not plugged in yet (plug it in to watch DHCP)"),
    # ---------------- VLAN 20 Servers ----------------
    _host("web", "Web-Server", "server", "192.168.20.11", "servers", 424, 540,
          "Campus website / student portal (HTTP 80, HTTPS 443)", {80: "http", 443: "http_443"}),
    _host("dns", "DNS-Server", "server", "192.168.20.10", "servers", 516, 540,
          "Translates names to IP addresses (UDP 53)", {53: "domain_u"}),
    _host("mail", "Mail-Server", "server", "192.168.20.12", "servers", 608, 540,
          "E-mail (SMTP 25)", {25: "smtp"}),
    _host("files", "File-Server", "server", "192.168.20.13", "servers", 700, 540,
          "Shared files (FTP 20/21, SSH 22, Telnet 23)", {21: "ftp", 20: "ftp_data", 23: "telnet", 22: "ssh"}),
    # ---------------- VLAN 30 Guest Wi-Fi ----------------
    _host("g_phone", "Guest-Phone", "phone", "192.168.30.21", "guest", 808, 540, "Visitor smartphone on Wi-Fi"),
    _host("g_laptop", "Guest-Laptop", "laptop", "192.168.30.22", "guest", 900, 540, "Visitor laptop on Wi-Fi"),
    _host("g_tablet", "Guest-Tablet", "tablet", "192.168.30.23", "guest", 992, 540, "Visitor tablet on Wi-Fi"),
    # ---------------- VLAN 40 Finance ----------------
    _host("fin1", "Finance-PC1", "pc", "192.168.40.21", "finance", 1144, 540, "Accounts / fees office"),
    _host("fin2", "Finance-PC2", "pc", "192.168.40.22", "finance", 1236, 540, "Accounts / fees office"),
]

# Every cable: (end A, end B, kind, capacity in Mbps, port on A, port on B)
#   kind: wan / access / trunk / wifi / backup (redundant cable, blocked by Spanning Tree)
# Capacities are "lab scale": the simulator produces only about 1 % of a real
# campus's traffic, so link speeds are scaled down by the same factor
# (2 Mbps here behaves like a 200 Mbps link would in a real campus).
LINKS = [
    ("inet_srv", "isp", "wan", 10, "eth0", "G0/1"),
    ("inet_users", "isp", "wan", 10, "-", "G0/2"),
    ("hacker", "isp", "wan", 10, "eth0", "G0/3"),
    ("isp", "fw", "wan", 2, "G0/0", "outside G1/1"),
    ("fw", "r1", "access", 2.5, "inside G1/2", "G0/0"),
    ("r1", "core_sw", "trunk", 3, "G0/1", "G0/1"),
    ("core_sw", "staff_sw", "trunk", 2.5, "F0/1", "G0/1"),
    ("core_sw", "srv_sw", "trunk", 2.5, "F0/2", "G0/1"),
    ("core_sw", "guest_ap", "trunk", 2.5, "F0/3", "Gi0"),
    ("core_sw", "fin_sw", "trunk", 2.5, "F0/4", "G0/1"),
    ("staff_sw", "srv_sw", "backup", 2.5, "G0/2", "G0/2"),
    ("staff_sw", "staff1", "access", 2, "F0/1", "eth0"),
    ("staff_sw", "staff2", "access", 2, "F0/2", "eth0"),
    ("staff_sw", "staff3", "access", 2, "F0/3", "eth0"),
    ("staff_sw", "intern", "access", 2, "F0/4", "eth0"),
    ("srv_sw", "web", "access", 2, "F0/1", "eth0"),
    ("srv_sw", "dns", "access", 2, "F0/2", "eth0"),
    ("srv_sw", "mail", "access", 2, "F0/3", "eth0"),
    ("srv_sw", "files", "access", 2, "F0/4", "eth0"),
    ("guest_ap", "g_phone", "wifi", 1.5, "Dot11Radio0", "wlan0"),
    ("guest_ap", "g_laptop", "wifi", 1.5, "Dot11Radio0", "wlan0"),
    ("guest_ap", "g_tablet", "wifi", 1.5, "Dot11Radio0", "wlan0"),
    ("fin_sw", "fin1", "access", 2, "F0/1", "eth0"),
    ("fin_sw", "fin2", "access", 2, "F0/2", "eth0"),
]

WIRELESS = {"g_phone", "g_laptop", "g_tablet"}   # drawn as dotted Wi-Fi links
SWITCHES = {"core_sw", "staff_sw", "srv_sw", "fin_sw", "guest_ap"}
ROUTERS = {"isp", "fw", "r1"}                    # Layer-3 devices (they rewrite MACs and lower the TTL)

# Spanning Tree timers (shortened from the 802.1D defaults of 15 s + 15 s so the demo is quick)
STP_LISTEN = 3
STP_LEARN = 3

# Wi-Fi (2.4 GHz) signal model: log-distance path loss, 10 map pixels = 1 metre
WIFI_TX_DBM = 20          # AP transmit power
WIFI_PL_1M = 40           # path loss at 1 m (2.4 GHz)
WIFI_N = 4.0              # path-loss exponent indoors with walls
WIFI_PX_PER_M = 10
WIFI_DROP_DBM = -80       # client loses the association below this
WIFI_JOIN_DBM = -75       # and re-joins only above this (hysteresis)


def lkey(a, b):
    return frozenset((a, b))


# Copper cable rule (Module 1 / Module 3, and Cisco Packet Tracer): unlike devices use a
# STRAIGHT-THROUGH cable, like devices use a CROSSOVER cable. Hosts, routers, the firewall and the
# access point transmit on pins 1-2 (MDI); switches transmit on pins 3-6 (MDI-X).
MDIX = {"core_sw", "staff_sw", "srv_sw", "fin_sw"}
CABLE_NAME = {"straight": "copper straight-through", "crossover": "copper crossover", "wireless": "wireless (802.11)"}


def needed_cable(a, b, kind):
    if kind == "wifi":
        return "wireless"
    return "straight" if (a in MDIX) != (b in MDIX) else "crossover"


class Topology:
    def __init__(self):
        import copy
        self.nodes = {n.id: copy.deepcopy(n) for n in NODES}
        self.links = {}
        for a, b, kind, cap, pa, pb in LINKS:
            need = needed_cable(a, b, kind)
            self.links[lkey(a, b)] = {"a": a, "b": b, "kind": kind, "cap": cap,
                                      "port": {a: pa, b: pb}, "cut": False, "need": need, "cable": need}
        self.links[lkey("staff_sw", "intern")]["cut"] = True     # Intern-PC starts unplugged
        self.unplugged = {"intern"}
        self.adj = {n: [] for n in self.nodes}
        for a, b, *_ in LINKS:
            self.adj[a].append(b)
            self.adj[b].append(a)
        self.home = {n: (self.nodes[n].x, self.nodes[n].y) for n in WIRELESS}
        self.wifi_down = set()          # wireless clients that lost the association
        # Spanning Tree state of each backup cable: blocking / listening / learning / forwarding
        self.stp = {k: {"state": "blocking", "since": 0.0} for k, l in self.links.items() if l["kind"] == "backup"}
        self.stp_log = []
        self.reindex()

    # ------------------------------------------------------------------ helpers
    def reindex(self):
        self.by_ip = {n.ip: n for n in self.nodes.values() if n.ip}
        self._path_cache = {}

    def link(self, a, b):
        return self.links.get(lkey(a, b))

    @staticmethod
    def broken(l):
        """Cable unplugged, or the wrong cable type (no auto-MDIX in this lab, as in the study modules)."""
        return l["cut"] or l["cable"] != l["need"]

    def down_reason(self, a, b):
        l = self.links[lkey(a, b)]
        A, B = self.nodes[l["a"]].label, self.nodes[l["b"]].label
        if l["cut"]:
            return f"cable unplugged between {A} and {B}"
        if l["cable"] != l["need"]:
            like = "like devices" if l["need"] == "crossover" else "unlike devices"
            return (f"wrong cable between {A} and {B}: a {CABLE_NAME[l['cable']]} cable is plugged in, but {like} "
                    f"need a {CABLE_NAME[l['need']]} cable - the transmit pins meet transmit pins, so the link stays down")
        if l["kind"] == "backup" and self.stp[lkey(a, b)]["state"] != "forwarding":
            return "Spanning Tree is still bringing the backup link up (listening / learning)"
        return f"link down between {A} and {B}"

    def set_cable(self, a, b, cable, now):
        l = self.links[lkey(a, b)]
        if l["kind"] == "wifi" or cable not in ("straight", "crossover"):
            return False
        l["cable"] = cable
        self._path_cache = {}
        self.stp_tick(now)
        return True

    def usable(self, a, b):
        """Can a frame cross this cable right now?"""
        l = self.links[lkey(a, b)]
        if self.broken(l):
            return False
        if l["kind"] == "wifi" and (a in self.wifi_down or b in self.wifi_down):
            return False
        if l["kind"] == "backup" and self.stp[lkey(a, b)]["state"] != "forwarding":
            return False
        return True

    def _l2(self, src, dst, ignore_failures=False):
        """Breadth-First Search through cables and switches only (never through a
        router or the firewall unless it is the start or the end of the search)."""
        prev, queue = {src: None}, deque([src])
        while queue:
            cur = queue.popleft()
            if cur == dst:
                break
            if cur != src and cur in ROUTERS:
                continue
            for nxt in self.adj[cur]:
                if nxt in prev:
                    continue
                l = self.links[lkey(cur, nxt)]
                ok = (l["kind"] != "backup") if ignore_failures else self.usable(cur, nxt)
                if ok:
                    prev[nxt] = cur
                    queue.append(nxt)
        if dst not in prev:
            return None
        hops, cur = [], dst
        while cur is not None:
            hops.append(cur)
            cur = prev[cur]
        return hops[::-1]

    def l3_route(self, src, dst):
        """The Layer-3 devices a packet must visit, like a routing table would decide:
        same subnet -> direct; different VLANs -> via R1 (router-on-a-stick);
        campus <-> Internet -> via R1, FW-EDGE and the ISP router."""
        S, D = self.nodes[src], self.nodes[dst]
        if src in ROUTERS or dst in ROUTERS:
            order = ["r1", "fw", "isp"]
            def chain(x):
                if x in ROUTERS:
                    return order[order.index(x):]
                return ["r1", "fw", "isp"] if self.nodes[x].zone != "internet" else ["isp"]
            a, b = chain(src), chain(dst)
            common = next(r for r in a if r in b)
            mid = a[: a.index(common) + 1] + b[: b.index(common)][::-1]
            return [src] + [m for m in mid if m not in (src, dst)] + [dst]
        if S.zone == D.zone == "internet":
            return [src, "isp", dst]
        if S.zone == D.zone:
            return [src, dst]
        if S.zone == "internet":
            return [src, "isp", "fw", "r1", dst]
        if D.zone == "internet":
            return [src, "r1", "fw", "isp", dst]
        return [src, "r1", dst]

    def _assemble(self, src, dst, ignore_failures):
        hops = self.l3_route(src, dst)
        path = [src]
        for a, b in zip(hops, hops[1:]):
            seg = self._l2(a, b, ignore_failures)
            if seg is None:
                return None, path
            path += seg[1:]
        return path, path

    def path(self, src, dst):
        """Working path (list of node ids, a switch may appear twice when a frame goes
        up the trunk to R1 and back down). Returns [] when the destination cannot be
        reached right now (cut cable, Wi-Fi lost)."""
        key = (src, dst)
        if key not in self._path_cache:
            p, _ = self._assemble(src, dst, False)
            self._path_cache[key] = p or []
        return self._path_cache[key]

    def full_path(self, src, dst):
        """Path as if every cable worked (used to show where a packet was lost)."""
        p, _ = self._assemble(src, dst, True)
        return p or []

    def break_index(self, path):
        """Index k of the first unusable cable path[k] - path[k+1] (or None)."""
        for k in range(len(path) - 1):
            if not self.usable(path[k], path[k + 1]):
                return k
        return None

    def zone_of_ip(self, ip):
        addr = ip_address(ip)
        for zid, z in ZONES.items():
            if z["subnet"] and addr in ip_network(z["subnet"]):
                return zid
        return "internet"

    def hosts(self, zone=None):
        """Hosts that can take part in traffic: they need a valid address in their own VLAN."""
        out = []
        for n in self.nodes.values():
            if not n.is_host or (zone is not None and n.zone != zone) or not n.ip:
                continue
            sub = ZONES.get(n.zone, {}).get("subnet")
            if sub and ip_address(n.ip) not in ip_network(sub):
                continue
            out.append(n)
        return out

    # ------------------------------------------------------------------ link failure + Spanning Tree
    def set_cut(self, a, b, cut, now):
        l = self.links[lkey(a, b)]
        l["cut"] = bool(cut)
        self._path_cache = {}
        self.stp_tick(now)

    def _switch_tree_ok(self, without_backup):
        """Is every switch reachable from the root bridge (CORE-SW)?"""
        seen, queue = {"core_sw"}, deque(["core_sw"])
        while queue:
            cur = queue.popleft()
            for nxt in self.adj[cur]:
                if nxt not in SWITCHES or nxt in seen:
                    continue
                l = self.links[lkey(cur, nxt)]
                if self.broken(l):
                    continue
                if l["kind"] == "backup" and (without_backup or self.stp[lkey(cur, nxt)]["state"] != "forwarding"):
                    continue
                seen.add(nxt)
                queue.append(nxt)
        return seen

    def stp_tick(self, now):
        """802.1D in miniature. A backup cable stays BLOCKING while the tree is
        complete. If a cable fails and a switch loses its path to the root
        bridge, the blocked port goes LISTENING -> LEARNING -> FORWARDING."""
        changed = False
        tree = self._switch_tree_ok(without_backup=True)
        for k, st in self.stp.items():
            l = self.links[k]
            a, b = l["a"], l["b"]
            needed = not self.broken(l) and ((a in tree) != (b in tree))
            old = st["state"]
            if not needed:
                if old != "blocking":
                    st.update(state="blocking", since=now)
                    self.stp_log.append((now, f"Primary path restored: {self.nodes[a].label} {l['port'][a]} back to BLOCKING"))
            else:
                if old == "blocking":
                    st.update(state="listening", since=now)
                    self.stp_log.append((now, f"Root port lost: backup {self.nodes[a].label} {l['port'][a]} <-> "
                                               f"{self.nodes[b].label} {l['port'][b]} -> LISTENING"))
                elif old == "listening" and now - st["since"] >= STP_LISTEN:
                    st.update(state="learning", since=now)
                    self.stp_log.append((now, "Backup port -> LEARNING (filling MAC table, still not forwarding)"))
                elif old == "learning" and now - st["since"] >= STP_LEARN:
                    st.update(state="forwarding", since=now)
                    self.stp_log.append((now, "Backup port -> FORWARDING: traffic flows over the backup cable"))
            changed |= st["state"] != old
        if changed:
            self._path_cache = {}
        self.stp_log = self.stp_log[-20:]

    # ------------------------------------------------------------------ Wi-Fi
    def rssi(self, nid):
        import math
        n, ap = self.nodes[nid], self.nodes["guest_ap"]
        d = max(1.0, math.hypot(n.x - ap.x, n.y - ap.y) / WIFI_PX_PER_M)
        return round(WIFI_TX_DBM - WIFI_PL_1M - 10 * WIFI_N * math.log10(d), 1), round(d, 1)

    def move(self, nid, x, y):
        n = self.nodes[nid]
        n.x, n.y = float(x), float(y)
        return self.wifi_update()

    def wifi_update(self):
        events = []
        for nid in WIRELESS:
            r, _ = self.rssi(nid)
            if nid not in self.wifi_down and r < WIFI_DROP_DBM:
                self.wifi_down.add(nid)
                events.append((nid, "disconnected", r))
            elif nid in self.wifi_down and r > WIFI_JOIN_DBM:
                self.wifi_down.discard(nid)
                events.append((nid, "connected", r))
        if events:
            self._path_cache = {}
        return events

    def wifi_info(self):
        out = {}
        for nid in sorted(WIRELESS):
            r, d = self.rssi(nid)
            out[nid] = {"rssi": r, "dist_m": d, "connected": nid not in self.wifi_down,
                        "x": self.nodes[nid].x, "y": self.nodes[nid].y, "home": self.home[nid],
                        "quality": 4 if r >= -55 else 3 if r >= -65 else 2 if r >= -72 else 1 if r >= -80 else 0}
        return out

    # ------------------------------------------------------------------ export
    def link_list(self):
        out = []
        for k, l in self.links.items():
            st = self.stp.get(k, {}).get("state")
            out.append({"a": l["a"], "b": l["b"], "kind": l["kind"], "cap": l["cap"],
                        "wireless": l["kind"] == "wifi", "cut": l["cut"], "stp": st,
                        "cable": l["cable"], "need": l["need"],
                        "pa": l["port"][l["a"]], "pb": l["port"][l["b"]],
                        "up": self.usable(l["a"], l["b"])})
        return out

    def to_dict(self):
        return {
            "nodes": [vars(n) | {"is_host": n.is_host} for n in self.nodes.values()],
            "links": self.link_list(),
            "zones": ZONES,
        }
