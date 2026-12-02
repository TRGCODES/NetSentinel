"""
netops.py - The "network engineer's toolbox" of NetSentinel.

Everything here works on the live simulated network (topology.py + engine.py):

  * Addressing      : MAC address of every interface, switch ports, NAT on FW-EDGE,
                      starting TTL of every operating system
  * Packet headers  : rebuilds a connection hop by hop - Ethernet MACs, 802.1Q VLAN
                      tag, IP addresses and TTL, TCP/UDP ports and flags, application
  * ping / tracert  : Windows-style output that obeys cables, Wi-Fi and the ACL
  * Device tables   : show ip route, show ip arp, show ip dhcp binding,
                      show mac address-table, show xlate (NAT), show dot11 associations
  * VLAN test       : which VLAN can reach which, and which ACL line decides
  * ACL parser      : turns a typed Cisco ACL line into a firewall Rule
  * pcap writer     : real Ethernet/IP/TCP/UDP/ICMP bytes that Wireshark opens
"""
import hashlib
import random
import struct
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

from firewall import ANY, Rule
from topology import GW, ROUTERS, SWITCHES, WIRELESS, ZONES

# ------------------------------------------------------------------ addressing
# Static NAT on FW-EDGE: the servers are published on public addresses.
STATIC_NAT = {"192.168.20.10": "203.0.113.10", "192.168.20.11": "203.0.113.11",
              "192.168.20.12": "203.0.113.12", "192.168.20.13": "203.0.113.13"}
PUBLIC_TO_INSIDE = {v: k for k, v in STATIC_NAT.items()}
PAT_ADDR = "203.0.113.2"            # everybody else shares the firewall's outside address (PAT)

OUI = {"pc": "f8:bc:12", "laptop": "3c:52:82", "phone": "a4:83:e7", "tablet": "8c:f5:a3",
       "server": "00:50:56", "cloud": "52:54:00", "hacker": "08:00:27",
       "router": "00:1b:54", "firewall": "00:1e:f7", "switch": "00:1a:a1", "ap": "00:24:97"}

# Starting TTL: Windows 128, Linux / Android / iOS 64
INIT_TTL = {"pc": 128, "laptop": 128, "cloud": 128, "phone": 64, "tablet": 64, "server": 64, "hacker": 64}

DHCP_POOLS = {"staff": ("STAFF", 24), "guest": ("GUEST", 2), "finance": ("FINANCE", 24)}   # name, lease hours


def mac(node_id, iface="", kind="pc"):
    h = hashlib.md5(f"{node_id}/{iface}".encode()).hexdigest()
    return f"{OUI.get(kind, '02:00:00')}:{h[0:2]}:{h[2:4]}:{h[4:6]}"


def cisco_mac(m):
    x = m.replace(":", "")
    return f"{x[0:4]}.{x[4:8]}.{x[8:12]}"


def node_mac(topo, nid):
    n = topo.nodes[nid]
    return mac(nid, "", n.kind)


def vlan_of(topo, nid):
    z = ZONES.get(topo.nodes[nid].zone)
    return z["vlan"] if z else None


def router_iface(topo, rid, toward, vlan=None):
    """(interface name, IP, MAC) of router/firewall `rid` on the side facing node `toward`."""
    n = topo.nodes[rid]
    if rid == "r1":
        if toward == "fw":
            return "GigabitEthernet0/0", "10.0.0.2", mac("r1", "G0/0", "router")
        v = vlan or 10
        return f"GigabitEthernet0/1.{v}", f"192.168.{v}.1", mac("r1", "G0/1", "router")
    if rid == "fw":
        if toward == "isp":
            return "outside", "203.0.113.2", mac("fw", "outside", "firewall")
        return "inside", "10.0.0.1", mac("fw", "inside", "firewall")
    if rid == "isp":
        if toward == "fw":
            return "GigabitEthernet0/0", "203.0.113.1", mac("isp", "G0/0", "router")
        port = topo.link(rid, toward)["port"][rid] if topo.link(rid, toward) else "G0/1"
        return port.replace("G", "GigabitEthernet"), "203.0.113.1", mac("isp", port, "router")
    return "-", n.ip, node_mac(topo, rid)


def is_outside_link(topo, a, b):
    """Links on the Internet side of FW-EDGE carry translated (public) addresses."""
    return topo.nodes[a].zone == "internet" and topo.nodes[b].zone == "internet" or {a, b} == {"isp", "fw"}


def nat_ip(ip, outside, sport=None, conn_id=0):
    """Address (and port) as seen on the outside of the firewall."""
    if not outside or not ip.startswith("192.168."):
        return ip, sport
    if ip in STATIC_NAT:
        return STATIC_NAT[ip], sport
    return PAT_ADDR, (None if sport is None else 20000 + (conn_id * 7919 + sport) % 40000)


def ttl_at(topo, path, i):
    """TTL carried on link i (between path[i] and path[i+1])."""
    init = INIT_TTL.get(topo.nodes[path[0]].kind, 64)
    return init - sum(1 for x in path[1:i + 1] if x in ROUTERS)


def l3_points(topo, path):
    return [i for i, x in enumerate(path) if i in (0, len(path) - 1) or x in ROUTERS]


def link_frame(topo, path, i, segment_vlan):
    """Ethernet addressing on link i of path."""
    pts = l3_points(topo, path)
    prev = max(p for p in pts if p <= i)
    nxt = min(p for p in pts if p >= i + 1)
    a, b = path[prev], path[nxt]
    vlan = segment_vlan(prev, nxt)
    src_mac = router_iface(topo, a, path[prev + 1], vlan)[2] if a in ROUTERS else node_mac(topo, a)
    dst_mac = router_iface(topo, b, path[nxt - 1], vlan)[2] if b in ROUTERS else node_mac(topo, b)
    l = topo.link(path[i], path[i + 1])
    tagged = l["kind"] in ("trunk", "backup")
    return src_mac, dst_mac, (vlan if tagged else None), l["kind"]


def make_segment_vlan(topo, path):
    def seg(prev, nxt):
        for idx in (prev, nxt):
            v = vlan_of(topo, path[idx]) if path[idx] not in ROUTERS else None
            if v:
                return v
        # router-to-router segment (r1 <-> fw) or internet: untagged
        if path[prev] == "r1" or path[nxt] == "r1":
            other = path[nxt] if path[prev] == "r1" else path[prev]
            if other not in ROUTERS:
                return vlan_of(topo, other)
        return None
    return seg


# ------------------------------------------------------------------ application layer
TELNET_GUESSES = ["admin/admin", "root/123456", "admin/password", "staff/staff123", "root/toor",
                  "admin/campus@1", "user/qwerty", "admin/letmein"]


def app_info(c, topo):
    pool, svc, port = c.get("pool", ""), c.get("service", ""), c.get("dport", 0)
    dst = topo.nodes.get(c["dst"])
    host = "www.example.com" if dst and dst.zone == "internet" else "portal.campus.edu"
    if pool in ("portsweep", "satan"):
        return "None", f"No data - a bare SYN to port {port} just to see whether it answers (port scan)"
    if pool == "neptune":
        return "None", "No data - SYN only, the attacker never completes the handshake (SYN flood)"
    if pool == "smurf":
        return "ICMP", f"Echo reply with {int(c.get('src_bytes', 0))}-byte payload that nobody asked for (ICMP flood)"
    if pool == "ipsweep":
        return "ICMP", "Echo request - 'is this address alive?' (ping sweep)"
    if pool == "ping":
        return "ICMP", "Echo request, 32 bytes 'abcdefghijklmnopqrstuvwabcdefghi' (uptime monitor)"
    if pool == "guess_passwd":
        guess = TELNET_GUESSES[c["id"] % len(TELNET_GUESSES)]
        return "Telnet", f"login: {guess.split('/')[0]} / Password: {guess.split('/')[1]}  ->  'Login incorrect'"
    if svc == "http":
        return "HTTP", f"GET /index.html HTTP/1.1  Host: {host}  ({int(c.get('dst_bytes', 0))} bytes returned)"
    if svc == "http_443":
        return "TLS", f"ClientHello, SNI = {host} (encrypted HTTPS)"
    if svc == "domain_u":
        return "DNS", "Standard query A portal.campus.edu  ->  answer 192.168.20.11"
    if svc == "smtp":
        return "SMTP", "EHLO sender.example  /  MAIL FROM:<news@sender.example>"
    if svc == "ftp":
        return "FTP", "USER staff  /  PASS ********  (FTP control channel)"
    if svc == "ftp_data":
        return "FTP-DATA", f"File transfer, {int(c.get('src_bytes', 0)) + int(c.get('dst_bytes', 0))} bytes"
    return "Data", f"{int(c.get('src_bytes', 0))} bytes"


FLAG_TEXT = {"SF": "completed normally: SYN, SYN-ACK, ACK, data, FIN",
             "S0": "half-open: SYN sent, no answer ever completed the handshake",
             "REJ": "rejected: the other side answered with RST",
             "RSTO": "reset by the client", "RSTR": "reset by the server", "SH": "SYN then FIN, no answer",
             "S1": "established, not closed", "OTH": "no SYN seen"}


def l4_info(c):
    p = c["protocol_type"]
    if p == "tcp":
        seq = (c["id"] * 2654435761) % 2 ** 32
        return {"proto": "TCP", "sport": c["sport"], "dport": c["dport"], "flags": "SYN",
                "seq": seq, "ack": 0, "window": 64240, "result": FLAG_TEXT.get(c["flag"], c["flag"])}
    if p == "udp":
        return {"proto": "UDP", "sport": c["sport"], "dport": c["dport"],
                "length": 8 + max(28, int(c.get("src_bytes", 0)))}
    typ = 0 if c.get("pool") == "smurf" else 8
    return {"proto": "ICMP", "type": typ, "code": 0,
            "name": "Echo (ping) reply" if typ == 0 else "Echo (ping) request"}


# ------------------------------------------------------------------ packet inspector
def drop_point(topo, c):
    """Node where the connection stopped, and why."""
    out = c.get("outcome", "delivered")
    if out in ("blocked by AI", "denied by ACL"):
        if c.get("rule") == "AP isolation":
            return "guest_ap", "Dropped by GUEST-AP client isolation (guests cannot talk to each other)"
        dev = "fw" if topo.nodes[c["src"]].zone == "internet" else "r1"
        who = "an AI rule" if out == "blocked by AI" else "the administrator's ACL"
        return dev, f"Dropped at {topo.nodes[dev].label} by {who} (ACL CAMPUS_EDGE line {c.get('rule')})"
    if out == "lost":
        return None, c.get("lost_reason", "Lost: no working path (cable cut or Wi-Fi disconnected)")
    return None, None


def inspect(topo, c):
    """Hop-by-hop view of the first packet of connection c."""
    path = list(c.get("path") or topo.path(c["src"], c["dst"]) or topo.full_path(c["src"], c["dst"]))
    stop, why = drop_point(topo, c)
    if stop and stop in path:
        path = path[: path.index(stop) + 1]
    if c.get("outcome") == "lost" and c.get("lost_k") is not None:
        path = path[: c["lost_k"] + 2]          # the last hop shown is the broken cable
    seg = make_segment_vlan(topo, path)
    hops = []
    app, app_text = app_info(c, topo)
    l4 = l4_info(c)
    for i in range(len(path) - 1):
        a, b = path[i], path[i + 1]
        sm, dm, vlan, kind = link_frame(topo, path, i, seg)
        out = is_outside_link(topo, a, b)
        sip, sport = nat_ip(c["src_ip"], out, c.get("sport"), c["id"])
        dip, dport = nat_ip(c["dst_ip"], out, c.get("dport"), c["id"])
        if dip == PAT_ADDR and c["dst_ip"] in STATIC_NAT:
            dip = STATIC_NAT[c["dst_ip"]]
        l = topo.link(a, b)
        hop = {
            "from": topo.nodes[a].label, "to": topo.nodes[b].label, "a": a, "b": b,
            "ports": f"{l['port'][a]} -> {l['port'][b]}", "kind": kind,
            "l2": {"medium": "802.11 Wi-Fi (WPA2-encrypted), bridged to Ethernet by GUEST-AP" if kind == "wifi"
                   else "Ethernet II + 802.1Q trunk" if vlan else "Ethernet II",
                   "src_mac": sm, "dst_mac": dm, "vlan": vlan},
            "l3": {"src": sip, "dst": dip, "ttl": ttl_at(topo, path, i), "proto": l4["proto"],
                   "nat": out and (sip != c["src_ip"] or dip != c["dst_ip"])},
            "l4": dict(l4, sport=sport if l4["proto"] != "ICMP" else None,
                       dport=dport if l4["proto"] != "ICMP" else None),
            "l7": {"app": app, "text": app_text},
            "notes": [],
        }
        if b in ROUTERS:
            hop["notes"].append(f"{topo.nodes[b].label} is a Layer-3 device: it strips the Ethernet header, "
                                f"lowers TTL by 1 and builds a new frame with its own MAC as source")
        if b == "fw" and out:
            hop["notes"].append("FW-EDGE translates the public address to the private one (NAT) and checks the connection")
        if a == "fw" and out:
            hop["notes"].append("FW-EDGE rewrote the private address to a public one (NAT/PAT) on the way out")
        if kind in ("trunk", "backup"):
            hop["notes"].append(f"802.1Q tag VLAN {vlan} added so the next switch knows which VLAN the frame belongs to")
        if kind == "backup":
            hop["notes"].append("This is the backup cable that Spanning Tree switched on")
        hops.append(hop)
    return {"id": c["id"], "t": round(c["time"], 2), "src": topo.nodes[c["src"]].label, "dst": topo.nodes[c["dst"]].label,
            "src_ip": c["src_ip"], "dst_ip": c["dst_ip"], "outcome": c.get("outcome", "delivered"),
            "truth": c.get("label", "normal"), "ai": c.get("ai"), "drop": why, "hops": hops,
            "service": c.get("service"), "flag": c.get("flag"), "path": path}


# ------------------------------------------------------------------ ping / traceroute
def _link_ms(topo, a, b, rng):
    l = topo.link(a, b)
    if l["kind"] == "wan":
        return 9 + rng.random() * 4 if "isp" in (a, b) and {a, b} != {"isp", "fw"} else 1.5 + rng.random()
    if l["kind"] == "wifi":
        cl = a if a in WIRELESS else b
        r, _ = topo.rssi(cl)
        return 2 + rng.random() * 3 + max(0, (-60 - r)) * 0.4
    return 0.1 + rng.random() * 0.25


def resolve(topo, src, target):
    """target = node id or IP typed by the user. Returns (node id or None, address shown, note)."""
    if target in topo.nodes:
        n = topo.nodes[target]
        ip = n.ip
        if topo.nodes[src].zone == "internet" and n.zone != "internet":
            ip = STATIC_NAT.get(n.ip, n.ip)
        return target, ip, None
    try:
        ip_address(target)
    except ValueError:
        return None, target, f"Ping request could not find host {target}. Please check the name and try again."
    inside = PUBLIC_TO_INSIDE.get(target)
    if inside:
        if topo.nodes[src].zone == "internet" or topo.zone_of_ip(target) == "internet":
            return topo.by_ip[inside].id, target, None
    n = topo.by_ip.get(target)
    if n is None:
        return None, target, None
    if topo.nodes[src].zone == "internet" and n.zone != "internet":
        return None, target, "private"            # 192.168.x.x is not routed on the Internet
    return n.id, target, None


def _reach(sim, src, dst):
    """Can an ICMP echo get from src to dst?  -> (ok, path, stop_index, reason, unreachable_from)"""
    topo, fw = sim.topo, sim.fw
    S, D = topo.nodes[src], topo.nodes[dst]
    if src in topo.wifi_down:
        return False, [], 0, "wifi", None
    path = topo.path(src, dst)
    if not path:
        full = topo.full_path(src, dst)
        k = topo.break_index(full) or 0
        gw_seen = next((x for x in full[:k + 1] if x in ROUTERS), None)
        return False, full, k, f"cable down between {topo.nodes[full[k]].label} and {topo.nodes[full[k + 1]].label}" \
            if len(full) > k + 1 else "no path", gw_seen
    if S.zone == D.zone and S.zone != "internet":
        if S.zone == "guest" and src != dst:
            return False, path, path.index("guest_ap"), "Blocked by GUEST-AP client isolation", None
        return True, path, len(path) - 1, "same VLAN - switched locally, no router or ACL involved", None
    ok, rule = fw.evaluate(S.ip, D.ip, "icmp", 0)
    if not ok:
        dev = "fw" if S.zone == "internet" else "r1"
        idx = path.index(dev) if dev in path else len(path) - 1
        line = rule.cisco() if rule else "deny ip any any (implicit)"
        who = "AI rule" if rule is not None and rule.origin == "AI" else "ACL line"
        return False, path, idx, f"Dropped at {topo.nodes[dev].label} by {who}: {line}", None
    line = rule.cisco() if rule else ""
    return True, path, len(path) - 1, f"permitted by ACL line: {line}", None


def _fmt_ms(v):
    return "<1ms" if v < 1 else f"={int(round(v))}ms"


def ping(sim, src, target, count=4):
    topo = sim.topo
    rng = random.Random(int(sim.t * 1000) + hash(src) % 997)
    dst, shown, note = resolve(topo, src, target)
    S = topo.nodes[src]
    out = []
    if note and note != "private":
        return {"text": note, "path": [], "stop": 0, "ok": False, "reason": note}
    out.append(f"Pinging {shown} with 32 bytes of data:")
    if dst is None or note == "private":
        reason = ("192.168.x.x addresses are private: they are not routed on the Internet. "
                  "Use the server's public (static NAT) address 203.0.113.x instead.") if note == "private" \
            else "no device has this address"
        out += ["Request timed out."] * count
        out += ["", f"Ping statistics for {shown}:", f"    Packets: Sent = {count}, Received = 0, Lost = {count} (100% loss),"]
        return {"text": "\n".join(out), "path": [], "stop": 0, "ok": False, "reason": reason}
    if dst == src:
        times = [0.0] * count
        ok, path, stop, reason = True, [src], 0, "loopback"
    else:
        ok, path, stop, reason, gw_seen = _reach(sim, src, dst)
    recv, times = 0, []
    D = topo.nodes[dst]
    for _ in range(count):
        if not ok:
            if reason == "wifi":
                out.append("PING: transmit failed. General failure.")
            elif gw_seen == "r1" and "cable" in reason:
                out.append(f"Reply from {GW.get(S.zone, S.gw)}: Destination host unreachable.")
            else:
                out.append("Request timed out.")
            continue
        lossy = any(topo.link(path[i], path[i + 1])["kind"] == "wifi" and
                    topo.rssi(path[i] if path[i] in WIRELESS else path[i + 1])[0] < -72 for i in range(len(path) - 1))
        if lossy and rng.random() < 0.3:
            out.append("Request timed out.")
            continue
        ms = 2 * sum(_link_ms(topo, path[i], path[i + 1], rng) for i in range(len(path) - 1))
        if dst == "web" and sim.series:
            ms += max(0, sim.series[-1]["latency"] - 30) * (0.6 + 0.8 * rng.random())
        ttl = INIT_TTL.get(D.kind, 64) - sum(1 for x in path[1:-1] if x in ROUTERS)
        times.append(ms)
        recv += 1
        out.append(f"Reply from {shown}: bytes=32 time{_fmt_ms(ms)} TTL={ttl}")
    lost = count - recv
    out += ["", f"Ping statistics for {shown}:",
            f"    Packets: Sent = {count}, Received = {recv}, Lost = {lost} ({round(100 * lost / count)}% loss),"]
    if times:
        r = [int(round(t)) for t in times]
        out += ["Approximate round trip times in milli-seconds:",
                f"    Minimum = {min(r)}ms, Maximum = {max(r)}ms, Average = {round(sum(r) / len(r))}ms"]
    if reason == "wifi":
        reason = f"{S.label} is not associated with GUEST-AP (Wi-Fi signal too weak)"
    return {"text": "\n".join(out), "path": path, "stop": stop, "ok": ok and recv > 0, "reason": reason}


def traceroute(sim, src, target):
    topo = sim.topo
    rng = random.Random(int(sim.t * 1000) + 17)
    dst, shown, note = resolve(topo, src, target)
    if note and note != "private":
        return {"text": f"Unable to resolve target system name {target}.", "path": [], "stop": 0, "ok": False, "reason": note}
    out = [f"Tracing route to {shown} over a maximum of 30 hops", ""]

    def tline(n, ms_list, ip):
        f = lambda v: "     *  " if v is None else (f"{'<1':>4} ms" if v < 1 else f"{int(round(v)):>4} ms")
        return f"{n:3d}  {f(ms_list[0])}  {f(ms_list[1])}  {f(ms_list[2])}  {ip}"

    if dst is None or note == "private":
        for n in range(1, 5):
            out.append(f"{n:3d}     *        *        *     Request timed out.")
        out += ["", "(stopped after 4 hops in the simulator - a real tracert keeps trying until hop 30)"]
        return {"text": "\n".join(out), "path": [], "stop": 0, "ok": False,
                "reason": "private address - not routed on the Internet" if note == "private" else "unknown address"}
    if src in topo.wifi_down:
        return {"text": "Unable to contact IP driver. General failure.", "path": [], "stop": 0, "ok": False,
                "reason": "not connected to Wi-Fi"}
    ok, path, stop, reason, _ = _reach(sim, src, dst) if dst != src else (True, [src], 0, "loopback", None)
    hop_nodes = [(i, x) for i, x in enumerate(path) if i > 0 and (x in ROUTERS or i == len(path) - 1)]
    n, acc = 0, 0.0
    for i, x in hop_nodes:
        acc = 2 * sum(_link_ms(topo, path[j], path[j + 1], rng) for j in range(i))
        if i > stop or (not ok and i == stop and x != dst and stop < len(path) - 1 and (x in ROUTERS and "Dropped" in reason)):
            break
        n += 1
        if x == dst:
            ip = shown
        else:
            ip = router_iface(topo, x, path[i - 1], vlan_of(topo, src) if topo.nodes[src].zone != "internet" else None)[1]
        ms = [acc * (0.85 + 0.3 * rng.random()) for _ in range(3)]
        out.append(tline(n, ms, ip))
        if x == dst:
            break
    if ok:
        out += ["", "Trace complete."]
    else:
        for _ in range(4):
            n += 1
            out.append(f"{n:3d}     *        *        *     Request timed out.")
        out += ["", "(stopped early in the simulator - a real tracert keeps trying until hop 30)"]
    return {"text": "\n".join(out), "path": path, "stop": stop, "ok": ok, "reason": reason}


# ------------------------------------------------------------------ device tables
def _ago(sim, t):
    return max(0.0, sim.t - t)


def _recent(sim, seconds):
    return [c for c in sim.recent if sim.t - c["time"] <= seconds]


def _iface_up(topo, a, b):
    return topo.usable(a, b)


def show_ip_route(sim, dev):
    topo = sim.topo
    codes = ["Codes: L - local, C - connected, S - static, R - RIP, O - OSPF,",
             "       * - candidate default, U - per-user static route", ""]
    if dev == "r1":
        up0, up1 = _iface_up(topo, "r1", "fw"), _iface_up(topo, "r1", "core_sw")
        lines = ["R1-CORE# show ip route"] + codes
        lines.append("Gateway of last resort is 10.0.0.1 to network 0.0.0.0" if up0 else "Gateway of last resort is not set")
        lines.append("")
        if up0:
            lines += ["S*    0.0.0.0/0 [1/0] via 10.0.0.1",
                      "      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks",
                      "C        10.0.0.0/30 is directly connected, GigabitEthernet0/0",
                      "L        10.0.0.2/32 is directly connected, GigabitEthernet0/0"]
        if up1:
            for v in (10, 20, 30, 40):
                lines += [f"      192.168.{v}.0/24 is variably subnetted, 2 subnets, 2 masks",
                          f"C        192.168.{v}.0/24 is directly connected, GigabitEthernet0/1.{v}",
                          f"L        192.168.{v}.1/32 is directly connected, GigabitEthernet0/1.{v}"]
        if not (up0 and up1):
            lines += ["", "! " + ", ".join(x for x, u in (("G0/0 (to FW-EDGE)", up0), ("G0/1 trunk (to CORE-SW)", up1)) if not u)
                      + " is DOWN - its routes were removed from the table"]
        return "\n".join(lines)
    if dev == "fw":
        up_o, up_i = _iface_up(topo, "fw", "isp"), _iface_up(topo, "fw", "r1")
        lines = ["FW-EDGE# show route", "Codes: L - local, C - connected, S - static, * - candidate default", ""]
        if up_o:
            lines += ["S*       0.0.0.0 0.0.0.0 [1/0] via 203.0.113.1, outside",
                      "C        203.0.113.0 255.255.255.0 is directly connected, outside",
                      "L        203.0.113.2 255.255.255.255 is directly connected, outside"]
        if up_i:
            lines += ["C        10.0.0.0 255.255.255.252 is directly connected, inside",
                      "L        10.0.0.1 255.255.255.255 is directly connected, inside",
                      "S        192.168.0.0 255.255.0.0 [1/0] via 10.0.0.2, inside"]
        return "\n".join(lines)
    if dev == "isp":
        lines = ["ISP-Router# show ip route"] + codes + ["Gateway of last resort is not set", ""]
        if _iface_up(topo, "isp", "fw"):
            lines += ["C        203.0.113.0/24 is directly connected, GigabitEthernet0/0",
                      "L        203.0.113.1/32 is directly connected, GigabitEthernet0/0"]
        lines += ["B        8.8.8.0/24 [20/0] via Internet peer, GigabitEthernet0/1",
                  "B        198.51.100.0/24 [20/0] via Internet peer, GigabitEthernet0/2"]
        return "\n".join(lines)
    return f"% {topo.nodes[dev].label} is a Layer-2 device: it has no routing table (try show mac address-table)"


def show_arp(sim, dev):
    topo = sim.topo
    if dev != "r1" and dev != "fw":
        n = topo.nodes[dev]
        if not n.is_host:
            return f"% {n.label} has no IP interfaces to resolve (Layer 2 only)"
        return host_arp(sim, dev)
    seen = {}
    for c in _recent(sim, 240):
        path = c.get("path") or []
        if dev not in path:
            continue
        i = path.index(dev)
        for j in (i - 1, i + 1):
            if not (0 <= j < len(path)):
                continue
            # walk to the next L3 point in that direction
            k = j
            step = 1 if j > i else -1
            while 0 < k < len(path) - 1 and path[k] not in ROUTERS and path[k] not in (c["src"], c["dst"]):
                k += step
            peer = path[k]
            if peer == dev:
                continue
            if peer in ROUTERS:
                name, ip, m = router_iface(topo, peer, path[k - step])
            else:
                ip, m = topo.nodes[peer].ip, node_mac(topo, peer)
                if dev == "fw" and topo.nodes[peer].zone == "internet":
                    continue
            if dev == "r1":
                iface = "GigabitEthernet0/0" if peer in ("fw",) else f"GigabitEthernet0/1.{vlan_of(topo, peer)}"
            else:
                iface = "outside" if peer == "isp" else "inside"
            seen[ip] = (c["time"], m, iface)
    rows = []
    if dev == "r1":
        own = [("10.0.0.2", mac("r1", "G0/0", "router"), "GigabitEthernet0/0")] + \
              [(f"192.168.{v}.1", mac("r1", "G0/1", "router"), f"GigabitEthernet0/1.{v}") for v in (10, 20, 30, 40)]
        lines = ["R1-CORE# show ip arp", "Protocol  Address          Age (min)  Hardware Addr   Type   Interface"]
        for ip, m, ifc in own:
            rows.append((ip, f"Internet  {ip:<16} {'-':>9}   {cisco_mac(m)}  ARPA   {ifc}"))
        for ip, (t, m, ifc) in seen.items():
            rows.append((ip, f"Internet  {ip:<16} {int(_ago(sim, t) // 60):>9}   {cisco_mac(m)}  ARPA   {ifc}"))
    else:
        lines = ["FW-EDGE# show arp"]
        rows.append(("203.0.113.1", f"\toutside 203.0.113.1 {cisco_mac(mac('isp', 'G0/0', 'router'))} 12"))
        for ip, (t, m, ifc) in seen.items():
            if ip != "203.0.113.1":
                rows.append((ip, f"\t{ifc} {ip} {cisco_mac(m)} {int(_ago(sim, t))}"))
    rows.sort(key=lambda r: tuple(int(x) for x in r[0].split(".")))
    lines += [r[1] for r in rows]
    if len(rows) <= 5 and dev == "r1":
        lines.append("! (entries appear as devices talk through R1 - start the simulation)")
    return "\n".join(lines)


def host_arp(sim, dev):
    topo = sim.topo
    n = topo.nodes[dev]
    gw = n.gw
    lines = ["C:\\> arp -a" if n.kind in ("pc", "laptop") else "$ arp -a", "",
             f"Interface: {n.ip} --- 0x6", "  Internet Address      Physical Address      Type"]
    peers = {}
    if n.zone != "internet":
        z = n.zone
        peers[gw] = mac("r1", "G0/1", "router")
        for c in _recent(sim, 240):
            for a, b in ((c["src"], c["dst"]), (c["dst"], c["src"])):
                if a == dev and topo.nodes[b].zone == z and b != dev:
                    peers[topo.nodes[b].ip] = node_mac(topo, b)
    else:
        peers["203.0.113.1"] = mac("isp", "G0/x", "router")
    for ip, m in sorted(peers.items(), key=lambda kv: tuple(int(x) for x in kv[0].split("."))):
        lines.append(f"  {ip:<21} {m.replace(':', '-'):<21} dynamic")
    if n.zone in ZONES and ZONES[n.zone]["subnet"]:
        bc = str(ip_network(ZONES[n.zone]["subnet"]).broadcast_address)
        lines.append(f"  {bc:<21} ff-ff-ff-ff-ff-ff     static")
    return "\n".join(lines)


def show_dhcp(sim, dev="r1"):
    topo = sim.topo
    if dev != "r1":
        return "% DHCP server runs on R1-CORE (ip dhcp pool STAFF / GUEST / FINANCE)"
    now = datetime.now()
    lines = ["R1-CORE# show ip dhcp binding",
             "Bindings from all pools not associated with VRF:",
             "IP address       Client-ID/              Lease expiration        Type       State      Interface",
             "                 Hardware address/",
             "                 User name"]
    for zone, (pool, hours) in DHCP_POOLS.items():
        for h in topo.hosts(zone):
            got = (sim.dhcp_time.get(h.id, 0.0))
            exp = now + timedelta(hours=hours) - timedelta(seconds=sim.t - got)
            cid = "01" + node_mac(topo, h.id).replace(":", "")
            cid = ".".join(cid[i:i + 4] for i in range(0, len(cid), 4))
            state = "Active" if h.id not in topo.wifi_down else "Active*"
            lines.append(f"{h.ip:<16} {cid:<23} {exp.strftime('%b %d %Y %I:%M %p'):<23} Automatic  {state:<10} "
                         f"GigabitEthernet0/1.{ZONES[zone]['vlan']}")
    lines += ["", "Pools: STAFF 192.168.10.0/24 (lease 1 day), GUEST 192.168.30.0/24 (lease 2 h),",
              "       FINANCE 192.168.40.0/24 (lease 1 day). Excluded .1 - .20 (gateway, servers, printers).",
              "       Server room VLAN 20 uses static addresses."]
    if topo.wifi_down:
        lines.append("* client is out of Wi-Fi range; the lease stays until it expires")
    return "\n".join(lines)


def switch_ports(topo, sw):
    out = {}
    for k, l in topo.links.items():
        if sw in (l["a"], l["b"]):
            other = l["b"] if l["a"] == sw else l["a"]
            out[other] = l["port"][sw]
    return out


def show_mac(sim, sw):
    topo = sim.topo
    if sw not in SWITCHES:
        return f"% {topo.nodes[sw].label} is not a switch (MAC tables live on switches)"
    ports = switch_ports(topo, sw)
    table = {}
    for c in _recent(sim, 300):
        path = c.get("path") or []
        if sw not in path:
            continue
        seg = make_segment_vlan(topo, path)
        dirs = []
        for i in (k for k, x in enumerate(path) if x == sw):
            dirs.append((i - 1, 1, i))
            if c.get("outcome") == "delivered" and i + 1 < len(path):
                dirs.append((i + 1, -1, i))
        for j, step, i in dirs:
            if not (0 <= j < len(path)):
                continue
            link_i = min(j, i)
            sm, dm, vlan, kind = link_frame(topo, path, link_i, seg)
            src_mac = sm if step == 1 else dm
            v = vlan or (vlan_of(topo, sw) if sw != "core_sw" else None) or seg(0, len(path) - 1) or 1
            table[(v, src_mac)] = (ports.get(path[j], "?"), c["time"])
    title = topo.nodes[sw].label
    if sw == "guest_ap":
        return show_dot11(sim)
    lines = [f"{title}# show mac address-table", "          Mac Address Table", "-------------------------------------------", "",
             "Vlan    Mac Address       Type        Ports", "----    -----------       --------    -----"]
    for (v, m), (port, t) in sorted(table.items(), key=lambda kv: (kv[0][0], kv[1][0])):
        lines.append(f"{v:>4}    {cisco_mac(m)}    DYNAMIC     {port}")
    lines.append(f"Total Mac Addresses for this criterion: {len(table)}")
    st = [f"{topo.nodes[l['a']].label} {l['port'][l['a']]} <-> {topo.nodes[l['b']].label} {l['port'][l['b']]}: "
          f"{topo.stp[k]['state'].upper()}" for k, l in topo.links.items() if l["kind"] == "backup" and sw in (l["a"], l["b"])]
    if st:
        lines += ["", f"{title}# show spanning-tree summary (backup cable)"] + ["  " + s for s in st]
    return "\n".join(lines)


def show_dot11(sim):
    topo = sim.topo
    lines = ["GUEST-AP# show dot11 associations", "", "802.11 Client Stations on Dot11Radio0:", "",
             "SSID [CAMPUS-GUEST] :", "",
             "MAC Address    IP address      Device      Name            Signal    Distance  State"]
    info = topo.wifi_info()
    for nid, w in info.items():
        n = topo.nodes[nid]
        state = "Assoc" if w["connected"] else "-- out of range"
        lines.append(f"{cisco_mac(node_mac(topo, nid))} {n.ip:<15} {n.kind:<11} {n.label:<15} "
                     f"{str(w['rssi']) + ' dBm':<9} {str(w['dist_m']) + ' m':<9} {state}")
    lines += ["", "Signal: > -55 dBm excellent, -55..-65 good, -65..-72 fair, -72..-80 poor (packet loss),",
              "        below -80 dBm the client loses the association."]
    return "\n".join(lines)


def show_xlate(sim, dev="fw"):
    topo = sim.topo
    if dev != "fw":
        return "% NAT runs on FW-EDGE (show xlate)"
    pat = []
    for c in _recent(sim, 30):
        path = c.get("path") or []
        if "fw" not in path or c.get("outcome") != "delivered":
            continue
        S = topo.nodes[c["src"]]
        if S.zone == "internet" or c["src_ip"] in STATIC_NAT:
            continue
        if c["protocol_type"] == "icmp":
            continue
        _, mp = nat_ip(c["src_ip"], True, c["sport"], c["id"])
        pat.append((c, mp))
    lines = ["FW-EDGE# show xlate", f"{len(STATIC_NAT) + len(pat)} in use, {len(STATIC_NAT) + len(pat) + 3} most used",
             "Flags: D - DNS, e - extended, I - identity, i - dynamic, r - portmap,",
             "       s - static, T - twice, N - net-to-net"]
    for ins, pub in STATIC_NAT.items():
        lines += [f"NAT from inside:{ins}/32 to outside:{pub}/32", "    flags s idle 0:00:00 timeout 0:00:00"]
    for c, mp in pat[-25:]:
        idle = int(_ago(sim, c["time"]))
        lines += [f"{c['protocol_type'].upper()} PAT from inside:{c['src_ip']}/{c['sport']} to outside:{PAT_ADDR}/{mp} "
                  f"flags ri idle 0:00:{idle:02d} timeout 0:00:30"]
    if not pat:
        lines.append("! (PAT entries appear when campus PCs browse the Internet - start the simulation)")
    return "\n".join(lines)


def ipconfig(sim, dev):
    topo = sim.topo
    n = topo.nodes[dev]
    if not n.is_host:
        ifs = "\n".join("  " + i for i in n.ifaces) or "  (no IP interfaces)"
        return f"{n.label}# show ip interface brief\n{ifs}"
    connected = dev not in topo.wifi_down
    mask = "255.255.255.0" if n.zone != "internet" else "255.255.255.0"
    dhcp = n.zone in DHCP_POOLS
    lines = ["C:\\> ipconfig /all", "", f"{'Wireless LAN adapter Wi-Fi' if dev in WIRELESS else 'Ethernet adapter Ethernet'}:", ""]
    if not connected:
        lines += ["   Media State . . . . . . . . . . . : Media disconnected (out of Wi-Fi range)"]
    lines += [f"   Physical Address. . . . . . . . . : {node_mac(topo, dev).replace(':', '-').upper()}",
              f"   DHCP Enabled. . . . . . . . . . . : {'Yes' if dhcp else 'No'}",
              f"   IPv4 Address. . . . . . . . . . . : {n.ip}(Preferred)",
              f"   Subnet Mask . . . . . . . . . . . : {mask}",
              f"   Default Gateway . . . . . . . . . : {n.gw}"]
    if dhcp:
        lines.append(f"   DHCP Server . . . . . . . . . . . : {n.gw}")
    if n.zone != "internet":
        lines.append("   DNS Servers . . . . . . . . . . . : 192.168.20.10")
    if dev in WIRELESS:
        w = topo.wifi_info()[dev]
        lines += ["   SSID. . . . . . . . . . . . . . . : CAMPUS-GUEST (WPA2-Personal, 2.4 GHz)",
                  f"   Signal. . . . . . . . . . . . . . : {w['rssi']} dBm at {w['dist_m']} m from GUEST-AP"]
    return "\n".join(lines)


COMMANDS = {
    "route": ("show ip route", show_ip_route),
    "arp": ("show ip arp / arp -a", show_arp),
    "dhcp": ("show ip dhcp binding", show_dhcp),
    "mac": ("show mac address-table", show_mac),
    "nat": ("show xlate", show_xlate),
    "wifi": ("show dot11 associations", lambda sim, dev: show_dot11(sim)),
    "ipconfig": ("ipconfig /all", ipconfig),
}


def device_commands(topo, dev):
    if dev == "r1":
        return ["route", "arp", "dhcp"]
    if dev == "fw":
        return ["nat", "route", "arp"]
    if dev == "isp":
        return ["route"]
    if dev == "guest_ap":
        return ["wifi", "mac"]
    if dev in SWITCHES:
        return ["mac"]
    return ["ipconfig", "arp"]


def run_command(sim, dev, cmd):
    if cmd not in COMMANDS:
        return "% Unknown command"
    return COMMANDS[cmd][1](sim, dev)


# ------------------------------------------------------------------ VLAN isolation test
PROBES = [("ping", "icmp", 0), ("web", "tcp", 80), ("DNS", "udp", 53), ("file (FTP)", "tcp", 21),
          ("remote login", "tcp", 23)]
ZONE_ORDER = ["staff", "servers", "guest", "finance", "internet"]
REP = {"staff": "staff1", "guest": "g_laptop", "finance": "fin1", "internet": "inet_users"}
SERVER_FOR = {80: "web", 53: "dns", 21: "files", 23: "files", 0: "web"}
INTERNET_FOR = {80: "inet_srv", 53: "inet_srv", 21: "inet_srv", 23: "inet_srv", 0: "inet_srv"}


def vlan_test(sim):
    topo, fw = sim.topo, sim.fw
    zname = {"staff": "VLAN 10 Staff", "servers": "VLAN 20 Servers", "guest": "VLAN 30 Guest",
             "finance": "VLAN 40 Finance", "internet": "Internet"}
    rows = []
    for zs in ZONE_ORDER:
        row = []
        for zd in ZONE_ORDER:
            probes = []
            for name, proto, port in PROBES:
                s = REP.get(zs, "web")
                if zd == "servers":
                    d = SERVER_FOR[port]
                elif zd == "internet":
                    d = INTERNET_FOR[port]
                elif zd == zs:
                    d = {"staff": "staff2", "guest": "g_phone", "finance": "fin2"}[zd]
                else:
                    d = REP[zd]
                if zs == "servers":
                    s = "web" if d != "web" else "dns"
                if s == d:
                    continue
                S, D = topo.nodes[s], topo.nodes[d]
                path = topo.path(s, d)
                if not path:
                    probes.append({"probe": name, "ok": False, "by": "no working path (cable cut / Wi-Fi lost)",
                                   "src": S.label, "dst": D.label})
                    continue
                if zs == zd and zs != "internet":
                    if zs == "guest":
                        probes.append({"probe": name, "ok": False, "by": "GUEST-AP client isolation",
                                       "src": S.label, "dst": D.label})
                    else:
                        probes.append({"probe": name, "ok": True, "by": "same VLAN: switched locally, no ACL",
                                       "src": S.label, "dst": D.label})
                    continue
                if zs == "internet" and zd == "internet":
                    probes.append({"probe": name, "ok": True, "by": "Internet traffic (not through the campus)",
                                   "src": S.label, "dst": D.label})
                    continue
                ok, rule = fw.evaluate(S.ip, D.ip, proto, port)
                probes.append({"probe": name, "ok": ok, "src": S.label, "dst": D.label,
                               "by": rule.cisco() if rule else "deny ip any any (implicit)",
                               "remark": rule.remark if rule else "nothing matched",
                               "origin": rule.origin if rule else "static"})
            n_ok = sum(p["ok"] for p in probes)
            verdict = "full" if n_ok == len(probes) else "none" if n_ok == 0 else "partial"
            row.append({"to": zd, "verdict": verdict, "allowed": n_ok, "total": len(probes), "probes": probes})
        rows.append({"from": zs, "cells": row})
    return {"zones": [zname[z] for z in ZONE_ORDER], "ids": ZONE_ORDER, "rows": rows}


# ------------------------------------------------------------------ ACL line parser
PORT_NAMES = {"www": 80, "http": 80, "https": 443, "telnet": 23, "ftp": 21, "ftp-data": 20, "smtp": 25,
              "domain": 53, "ssh": 22, "pop3": 110, "snmp": 161, "tftp": 69, "bootps": 67, "ntp": 123}


def _err(tokens, idx, msg="% Invalid input detected at '^' marker."):
    pre = " ".join(tokens[:idx])
    caret = " " * (len(pre) + (1 if pre else 0)) + "^"
    return {"error": msg, "line": " ".join(tokens), "caret": caret}


def parse_acl(line, next_seq):
    """Parse '[no] [seq] permit|deny proto src [dst] [eq|range|gt|lt ports]'.
    Returns {"rule": Rule} or {"delete": seq} or {"error": ...}."""
    raw = line.strip()
    if raw.lower().startswith("r1-core(config-ext-nacl)#"):
        raw = raw.split("#", 1)[1].strip()
    tokens = raw.split()
    if not tokens:
        return {"error": "% Type a rule, e.g.  25 deny tcp 192.168.30.0 0.0.0.255 host 192.168.20.11 eq 80"}
    low = [t.lower() for t in tokens]
    i = 0
    if low[0] == "no":
        if len(low) == 2 and low[1].isdigit():
            return {"delete": int(low[1])}
        return _err(tokens, 1, "% Use  no <sequence number>  to delete a line, e.g.  no 25")
    seq = None
    if low[i].isdigit():
        seq = int(low[i])
        if not 1 <= seq <= 2147483647:
            return _err(tokens, i)
        i += 1
    if i >= len(low) or low[i] not in ("permit", "deny"):
        return _err(tokens, i)
    action = low[i]
    i += 1
    if i >= len(low) or low[i] not in ("ip", "tcp", "udp", "icmp"):
        return _err(tokens, i, "% Protocol must be ip, tcp, udp or icmp")
    proto = low[i]
    i += 1

    def addr(i):
        if i >= len(low):
            return None, i, "% Incomplete command."
        if low[i] == "any":
            return ANY, i + 1, None
        if low[i] == "host":
            try:
                return str(ip_network(f"{tokens[i + 1]}/32")), i + 2, None
            except (ValueError, IndexError):
                return None, i + 1, None
        if "/" in tokens[i]:
            try:
                return str(ip_network(tokens[i], strict=False)), i + 1, None
            except ValueError:
                return None, i, None
        try:
            ip_address(tokens[i])
            net = ip_network(f"{tokens[i]}/{tokens[i + 1]}", strict=False)   # wildcard mask
            return str(net), i + 2, None
        except (ValueError, IndexError):
            return None, i, None

    src, i2, e = addr(i)
    if src is None:
        return _err(tokens, i2, e or "% Invalid source (use any, host A.B.C.D or A.B.C.D wildcard)")
    i = i2
    dst, i2, e = addr(i)
    if dst is None:
        return _err(tokens, i2, e or "% Invalid destination (use any, host A.B.C.D or A.B.C.D wildcard)")
    i = i2
    op, ports = "eq", ()
    if i < len(low):
        if proto not in ("tcp", "udp"):
            return _err(tokens, i, "% Port numbers only make sense with tcp or udp")
        if low[i] not in ("eq", "range", "gt", "lt"):
            return _err(tokens, i)
        op = low[i]
        vals = []
        for t in low[i + 1:]:
            v = PORT_NAMES.get(t, int(t) if t.isdigit() else None)
            if v is None or not 0 < v < 65536:
                return _err(tokens, low.index(t, i + 1), "% Invalid port")
            vals.append(v)
        need = {"eq": None, "range": 2, "gt": 1, "lt": 1}[op]
        if not vals or (need and len(vals) != need) or (op == "eq" and len(vals) > 10):
            return _err(tokens, len(tokens), "% Incomplete command." if not vals else "% Wrong number of ports")
        if op == "range" and vals[0] > vals[1]:
            return _err(tokens, len(tokens) - 1, "% Range start must be lower than range end")
        ports = tuple(vals)
    rule = Rule(seq if seq is not None else next_seq, action, src, dst, proto, ports,
                "Typed by the administrator in the rule editor", "manual", 0, 0.0, op)
    return {"rule": rule, "auto_seq": seq is None}


# ------------------------------------------------------------------ pcap (Wireshark) export
def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _mac_b(m):
    return bytes(int(x, 16) for x in m.split(":"))


def _ip_b(ip):
    return bytes(int(x) for x in ip.split("."))


def _eth(src_mac, dst_mac, vlan, payload):
    h = _mac_b(dst_mac) + _mac_b(src_mac)
    if vlan:
        h += struct.pack("!HH", 0x8100, vlan & 0x0FFF)
    return h + struct.pack("!H", 0x0800) + payload


def _ipv4(src, dst, proto, ttl, payload, ident):
    ver = 0x45
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", ver, 0, total, ident & 0xFFFF, 0x4000 if proto == 6 else 0,
                      max(1, ttl), proto, 0, _ip_b(src), _ip_b(dst))
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", syn_opts=False):
    opts = struct.pack("!BBH", 2, 4, 1460) if syn_opts else b""
    off = (20 + len(opts)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq % 2 ** 32, ack % 2 ** 32, off << 4, flags, 64240, 0, 0) + opts
    pseudo = _ip_b(src) + _ip_b(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = _csum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


def _udp(src, dst, sport, dport, payload):
    ln = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport, dport, ln, 0)
    pseudo = _ip_b(src) + _ip_b(dst) + struct.pack("!BBH", 0, 17, ln)
    c = _csum(pseudo + hdr + payload) or 0xFFFF
    return hdr[:6] + struct.pack("!H", c) + payload


def _icmp(typ, ident, seq, payload):
    hdr = struct.pack("!BBHHH", typ, 0, 0, ident, seq)
    c = _csum(hdr + payload)
    return hdr[:2] + struct.pack("!H", c) + hdr[4:] + payload


def _dns_query(qid, name="portal.campus.edu"):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def _dns_answer(qid, ip="192.168.20.11", name="portal.campus.edu"):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return (struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + q + struct.pack("!HH", 1, 1)
            + struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + _ip_b(ip))


def _payloads(c, topo):
    """Client and server application bytes (trimmed to one segment each)."""
    svc, pool = c.get("service"), c.get("pool")
    sb, db = int(c.get("src_bytes", 0)), int(c.get("dst_bytes", 0))
    host = "www.example.com" if topo.nodes[c["dst"]].zone == "internet" else "portal.campus.edu"

    def pad(b, n):
        n = min(max(n, len(b)), 1400)
        return (b + b"." * n)[:n]
    if pool == "guess_passwd":
        u, p = TELNET_GUESSES[c["id"] % len(TELNET_GUESSES)].split("/")
        return f"{u}\r\n{p}\r\n".encode(), b"\r\nLogin incorrect\r\nlogin: "
    if svc == "http":
        req = f"GET /index.html HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n".encode()
        body = b"<html><head><title>Campus Portal</title></head><body>Welcome</body></html>"
        resp = f"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {max(db, len(body))}\r\n\r\n".encode() + body
        return req, pad(resp, db)
    if svc == "smtp":
        return b"EHLO sender.example\r\nMAIL FROM:<news@sender.example>\r\n", b"250-mail.campus.edu Hello\r\n250 OK\r\n"
    if svc == "ftp":
        return b"USER staff\r\nPASS ********\r\n", b"331 Password required\r\n230 Login successful.\r\n"
    if svc == "ftp_data":
        return pad(b"%PDF-1.4 shared-file ", sb) if sb else b"", pad(b"", min(db, 1400)) if db else b""
    if svc == "http_443":
        return pad(b"\x16\x03\x01\x00\xa5\x01", 200), pad(b"\x16\x03\x03\x00\x7a\x02", 160)
    return (pad(b"", sb) if sb else b""), (pad(b"", db) if db else b"")


def capture_link(topo, c, path):
    """Index of the link where the capture is taken: the cable INTO the device that
    runs the ACL (FW-EDGE for Internet sources, R1-CORE for campus sources)."""
    dev = "fw" if topo.nodes[c["src"]].zone == "internet" else "r1"
    if dev in path and path.index(dev) > 0:
        return path.index(dev) - 1
    return 0


def conn_packets(topo, c, t0):
    """All packets of one connection as (timestamp, frame bytes) on the capture link."""
    path = list(c.get("path") or [])
    out = c.get("outcome", "delivered")
    if len(path) < 2 or out == "lost":
        return []
    stop, _ = drop_point(topo, c)
    full = path[: path.index(stop) + 1] if stop and stop in path else path
    i = capture_link(topo, c, path)
    if i >= len(full) - 1:
        return []
    seg = make_segment_vlan(topo, path)
    sm, dm, vlan, _ = link_frame(topo, path, i, seg)
    outside = is_outside_link(topo, path[i], path[i + 1])
    sip, sport = nat_ip(c["src_ip"], outside, c.get("sport"), c["id"])
    dip, dport = nat_ip(c["dst_ip"], outside, c.get("dport"), c["id"])
    if c["dst_ip"] in STATIC_NAT and outside:
        dip = STATIC_NAT[c["dst_ip"]]
    ttl_f = ttl_at(topo, path, i)
    D = topo.nodes[c["dst"]]
    ttl_r = INIT_TTL.get(D.kind, 64) - sum(1 for x in path[i + 1:-1] if x in ROUTERS)
    t = t0 + c["time"]
    ident = (c["id"] * 31) & 0xFFFF
    pk = []
    reached = out in ("delivered", "failed")

    def fwd(payload, proto, dt):
        pk.append((t + dt, _eth(sm, dm, vlan, _ipv4(sip, dip, proto, ttl_f, payload, ident + len(pk)))))

    def rev(payload, proto, dt):
        pk.append((t + dt, _eth(dm, sm, vlan, _ipv4(dip, sip, proto, ttl_r, payload, ident + 500 + len(pk)))))

    p = c["protocol_type"]
    if p == "tcp":
        cs = (c["id"] * 2654435761) % 2 ** 32
        ss = (c["id"] * 40503 + 12345) % 2 ** 32
        SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04
        fwd(_tcp(sip, dip, sport, dport, cs, 0, SYN, syn_opts=True), 6, 0)
        flag = c.get("flag")
        if not reached:
            return pk
        if flag == "REJ":
            rev(_tcp(dip, sip, dport, sport, 0, cs + 1, RST | ACK), 6, 0.0004)
        elif flag in ("S0",) or out == "failed":
            if c.get("pool") == "neptune":
                rev(_tcp(dip, sip, dport, sport, ss, cs + 1, SYN | ACK, syn_opts=True), 6, 0.0003)
        else:
            cp, sp = _payloads(c, topo)
            rev(_tcp(dip, sip, dport, sport, ss, cs + 1, SYN | ACK, syn_opts=True), 6, 0.0003)
            fwd(_tcp(sip, dip, sport, dport, cs + 1, ss + 1, ACK), 6, 0.0006)
            dt = 0.0008
            if cp:
                fwd(_tcp(sip, dip, sport, dport, cs + 1, ss + 1, PSH | ACK, cp), 6, dt)
                dt += 0.0004
            if sp:
                rev(_tcp(dip, sip, dport, sport, ss + 1, cs + 1 + len(cp), PSH | ACK, sp), 6, dt + 0.002)
                dt += 0.0025
            fwd(_tcp(sip, dip, sport, dport, cs + 1 + len(cp), ss + 1 + len(sp), FIN | ACK), 6, dt + 0.001)
            rev(_tcp(dip, sip, dport, sport, ss + 1 + len(sp), cs + 2 + len(cp), FIN | ACK), 6, dt + 0.0014)
            fwd(_tcp(sip, dip, sport, dport, cs + 2 + len(cp), ss + 2 + len(sp), ACK), 6, dt + 0.0017)
    elif p == "udp":
        qid = c["id"] & 0xFFFF
        fwd(_udp(sip, dip, sport, dport, _dns_query(qid)), 17, 0)
        if reached:
            ans = "192.168.20.11" if not outside else "203.0.113.11"
            rev(_udp(dip, sip, dport, sport, _dns_answer(qid, ans)), 17, 0.0009)
    else:
        size = int(c.get("src_bytes", 32)) or 32
        if c.get("pool") == "smurf":
            fwd(_icmp(0, c["id"] & 0xFFFF, 1, (b"\x00" * min(size, 1472))), 1, 0)
        else:
            pl = b"abcdefghijklmnopqrstuvwabcdefghi" if c.get("pool") == "ping" else b"\x00" * min(max(size - 8, 8), 56)
            fwd(_icmp(8, 1, c["id"] & 0xFFFF, pl), 1, 0)
            if reached:
                rev(_icmp(0, 1, c["id"] & 0xFFFF, pl), 1, 0.0007)
    return pk


def build_pcap(sim, seconds=30, limit=4000):
    """Classic libpcap file (Ethernet link type) of the last `seconds` of traffic."""
    topo = sim.topo
    t0 = sim.wall_start
    conns = [c for c in sim.recent if sim.t - c["time"] <= seconds][-limit:]
    packets = []
    for c in conns:
        packets += conn_packets(topo, c, t0)
    packets.sort(key=lambda x: x[0])
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for ts, frame in packets:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1000000:
            sec, usec = sec + 1, usec - 1000000
        out.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
    return b"".join(out), len(packets), len(conns)


# ------------------------------------------------------------------ bandwidth
def wire_bytes(c):
    """Approximate bytes on the wire for one connection, in each direction."""
    sb = min(int(c.get("src_bytes", 0)), 30000)
    db = min(int(c.get("dst_bytes", 0)), 30000)
    p, flag, out = c["protocol_type"], c.get("flag"), c.get("outcome")
    reached = out in ("delivered", "failed")
    if p == "tcp":
        if flag == "S0" or out == "failed":
            return 66, (66 * 5 if reached and c.get("pool") == "neptune" else 0)   # server retries SYN-ACK
        if flag == "REJ" or not reached:
            return 66, (60 if reached else 0)
        n_up = 4 + (sb + 1459) // 1460
        n_dn = 3 + (db + 1459) // 1460
        return sb + 58 * n_up, db + 58 * n_dn
    if p == "icmp":
        size = max(int(c.get("src_bytes", 32)), 32) + 42
        return size, (size if reached and c.get("pool") != "smurf" else 0)
    return sb + 42 + 28, ((db or 60) + 42 if reached else 0)
