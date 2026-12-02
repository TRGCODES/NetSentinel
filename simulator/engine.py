"""
engine.py - The heart of NetSentinel: runs the network second by second.

Every simulated second (one "tick"):
  1. Devices generate normal traffic; running attacks generate attack traffic.
  2. Each connection crosses R1-CORE / FW-EDGE, where the ACL firewall decides
     permit or deny (first match, like Cisco).
  3. Permitted connections reach their server, which has limited capacity:
     a SYN flood fills the web server's connection queue, an ICMP flood eats
     its CPU, a brute-force attack keeps guessing passwords.
  4. The AI sensor on R1-CORE turns every connection into 41 features and the
     Random Forest classifies it (normal / attack + family + confidence).
  5. Response, depending on the AI mode:
        OFF : nothing - see what happens to an unprotected network
        IDS : alert the administrator, who can click "Block"
        IPS : automatically insert a quarantine rule at the top of the ACL
  6. Metrics are updated: service health, detection accuracy, incidents.

Network realism added in version 3:
  * a connection only travels if there is a working path (cut cables, Spanning
    Tree backup cable, Wi-Fi association) - otherwise it is "lost"
  * guests on the Wi-Fi cannot reach each other (AP client isolation); other
    devices in the same VLAN are switched locally without crossing the ACL
  * every cable's bandwidth is measured in Mbps each second
  * the last few thousand connections are kept for the packet inspector,
    the device tables (ARP / MAC / NAT) and the Wireshark .pcap export
"""
import random
import sys
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ai"))
sys.path.insert(0, str(ROOT / "simulator"))

from detector import Detector            # noqa: E402
from features import FeatureExtractor   # noqa: E402
from firewall import Firewall           # noqa: E402
from topology import Topology, lkey     # noqa: E402
import netops                             # noqa: E402
import traffic                            # noqa: E402

# ---------------- tunable settings (explained in docs/NetSentinel_Project_Guide.pdf) ----------------
WEB_CAPACITY = 200          # connections per second the web server can process
SYN_BACKLOG = 256           # half-open connections the web server can hold
SYN_TIMEOUT = 4             # seconds a half-open connection stays in the queue
CRACK_AFTER = 120           # failed guesses before the weak password is found
BLOCK_WINDOW = 4            # seconds of history the AI looks at per source
BLOCK_MIN_FLAGGED = 8       # at least this many malicious connections ...
BLOCK_MIN_FRACTION = 0.7    # ... making up at least 70 % of that source's traffic
BLOCK_MIN_SHARE = 0.2       # ... and at least 20 % of all malicious traffic (top talker)
BLOCK_MIN_CONF = 0.8        # ... with an average confidence of at least 80 %
HISTORY = 120               # seconds of chart history kept
RECENT = 6000               # connections kept for the packet inspector / pcap / device tables


def _no_session(c):
    """The server never answered: no bytes back, no login, no session content."""
    for k in ("dst_bytes", "duration", "hot", "logged_in", "num_compromised", "root_shell",
              "su_attempted", "num_root", "num_file_creations", "num_shells", "num_access_files",
              "is_guest_login"):
        c[k] = 0


class Simulation:
    def __init__(self, seed=None, load_ai=True):
        self.lock = threading.RLock()
        self.seed = seed
        self.topo = Topology()
        self.profiles = traffic.Profiles(seed or 7)
        self.detector = Detector() if load_ai else None
        self.speed = 1.0
        self.mode = "ips"
        self.running = False
        self.on_step = None          # optional callback run after every tick (the "no-AI twin")
        self._thread = None
        self.reset()

    # ------------------------------------------------------------------ control
    def reset(self):
        with self.lock:
            if self.seed is not None:
                random.seed(self.seed)
                np.random.seed(self.seed)
            self.t = 0.0
            self.topo = Topology()                  # fresh cables, Wi-Fi positions and addresses
            self.recent = deque(maxlen=RECENT)
            self.link_load = {}                     # link key -> {"ab": Mbps, "ba": Mbps, "util": 0..1}
            self.dhcp_time = {}                     # host -> sim time it got its DHCP lease
            self.wall_start = time.time()           # real clock at t = 0 (for pcap timestamps)
            self.long = deque(maxlen=3600)          # 1 h of per-second history (incident reports)
            self.events = deque(maxlen=40)          # network events: cable cut, STP, Wi-Fi, IP change
            self.fw = Firewall()
            self.fx = FeatureExtractor()
            self.attacks = {}
            self.incidents = []
            self.alerts = deque(maxlen=60)
            self.log = deque(maxlen=40)
            self.anim = []
            self.series = deque(maxlen=HISTORY)
            self.conf = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
            self.per_src = defaultdict(deque)       # src_ip -> deque[(t, flagged, conf, family)]
            self.backlog = deque()                  # expiry times of half-open connections on web
            self.web_load_prev = 0.0
            self.failed_logins = 0
            self.cracked = False
            self.recommend = {}                      # IDS mode: ip -> recommendation
            self.fw_log = deque(maxlen=40)           # every change the AI / admin made to the firewall
            self._last_alert = {}
            self._next_attack_id = 1
            self.capture = None                      # list -> collect labelled records (dataset building)
            self.totals = {"conns": 0, "blocked_by_ai": 0, "denied_by_acl": 0,
                           "legit_web_ok": 0, "legit_web_fail": 0}

    def set_mode(self, mode):
        assert mode in ("off", "ids", "ips")
        with self.lock:
            self.mode = mode

    def start(self):
        self.running = True
        if not self._thread or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()

    def pause(self):
        self.running = False

    def _loop(self):
        while True:
            if self.running:
                started = time.time()
                self.step()
                time.sleep(max(0.05, 1.0 / self.speed - (time.time() - started)))
            else:
                time.sleep(0.1)

    # ------------------------------------------------------------------ attacks
    def launch(self, kind, src=None, dst=None, rate_mult=1.0):
        spec = traffic.ATTACKS[kind]
        with self.lock:
            aid = self._next_attack_id
            self._next_attack_id += 1
            src = src or spec["default_src"]
            dst = dst or spec["default_dst"]
            self.attacks[aid] = {"id": aid, "type": kind, "src": src, "dst": dst, "rate_mult": rate_mult}
            n = self.topo.nodes
            self.incidents.append({
                "id": aid, "type": kind, "name": spec["name"], "family": spec["family"],
                "src": src, "src_label": n[src].label, "src_ip": n[src].ip,
                "dst": dst, "dst_label": n[dst].label if dst in n else "Whole network",
                "start": self.t, "first_detect": None, "blocked": None, "stopped": None,
                "attempts": 0, "reached": 0, "blocked_attempts": 0, "discovered": set(),
                "legit_failures": 0, "what": spec["what"],
            })
            return aid

    def stop_attack(self, aid=None):
        with self.lock:
            ids = [aid] if aid else list(self.attacks)
            for i in ids:
                self.attacks.pop(i, None)
                for inc in self.incidents:
                    if inc["id"] == i and inc["stopped"] is None:
                        inc["stopped"] = self.t

    def block(self, ip, reason="Blocked by administrator", origin_family="manual"):
        """Administrator clicks "Block" (alert-only mode). Applies the AI's suggested rule."""
        with self.lock:
            reco = self.recommend.pop(ip, None)
            if reco:
                rule = self.fw.add_ai_rule(ip, reco["dst"], reco["proto"], reco["ports"], reco["remark"], self.t)
                threat, family, conf, why = reco["threat"], reco["family"], reco["conf"], reco["why"]
            else:
                rule = self.fw.quarantine(ip, reason, self.t)
                threat, family, conf, why = "Manual quarantine", origin_family, None, reason
            if rule:
                self._rule_added(rule, ip, threat, family, conf, why, by="admin (approved AI advice)")
            return rule is not None

    # ------------------------------------------------------------------ network operations
    def event(self, kind, text):
        self.events.appendleft({"t": self.t, "kind": kind, "text": text})

    def cut(self, a, b, cut=True):
        with self.lock:
            l = self.topo.link(a, b)
            if l is None or l["kind"] == "wifi":
                return False
            self.topo.set_cut(a, b, cut, self.t)
            n = self.topo.nodes
            self.event("link", f"Cable {n[a].label} {l['port'][a]} <-> {n[b].label} {l['port'][b]} "
                               f"{'CUT (link down)' if cut else 'repaired (link up)'}")
            return True

    def set_cable(self, a, b, cable):
        with self.lock:
            l = self.topo.link(a, b)
            if l is None or not self.topo.set_cable(a, b, cable, self.t):
                return False
            n = self.topo.nodes
            ok = l["cable"] == l["need"]
            self.event("link", f"{n[a].label} {l['port'][a]} <-> {n[b].label} {l['port'][b]} now uses a "
                               f"{'straight-through' if cable == 'straight' else 'crossover'} cable "
                               f"({'correct: link up' if ok else 'WRONG type: link down'})")
            return True

    def move(self, nid, x, y):
        with self.lock:
            if nid not in self.topo.home:
                return []
            evs = self.topo.move(nid, x, y)
            for who, what, r in evs:
                lbl = self.topo.nodes[who].label
                if what == "connected":
                    self.dhcp_time[who] = self.t
                    self.event("wifi", f"{lbl} re-joined CAMPUS-GUEST at {r} dBm (802.11 association + DHCP renew)")
                else:
                    self.event("wifi", f"{lbl} lost the Wi-Fi association: signal {r} dBm is below -80 dBm")
            return evs

    def change_ip(self, nid, new_ip):
        """The attacker gets a new public IP (new ISP lease, VPN, proxy...)."""
        from ipaddress import ip_address
        with self.lock:
            try:
                addr = ip_address(new_ip.strip())
            except ValueError:
                return False, f"'{new_ip}' is not a valid IPv4 address"
            if addr.version != 4:
                return False, "Use an IPv4 address"
            new_ip = str(addr)
            if addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_unspecified or \
                    new_ip.startswith("192.168."):
                if not new_ip.startswith("203.0.113.") and not new_ip.startswith("198.51.100."):
                    return False, "The attacker is on the Internet: use a public address (e.g. 203.0.113.99 or 45.33.12.7)"
            if new_ip in self.topo.by_ip or new_ip in netops.PUBLIC_TO_INSIDE or new_ip in (netops.PAT_ADDR, "203.0.113.1"):
                return False, f"{new_ip} is already used by another device"
            n = self.topo.nodes[nid]
            old = n.ip
            n.ip = new_ip
            self.topo.reindex()
            for inc in self.incidents:
                if inc["src"] == nid and inc["stopped"] is None:
                    inc.setdefault("ip_changes", []).append({"t": self.t, "old": old, "new": new_ip,
                                                             "detected": None, "caught": None})
                    inc["src_ip"] = new_ip
            self.event("ip", f"{n.label} changed its IP {old} -> {new_ip}. The old AI rule no longer matches it.")
            return True, old

    def manual_rule(self, line):
        """Administrator types one Cisco ACL line in the rule editor."""
        with self.lock:
            res = netops.parse_acl(line, self.fw.next_seq())
            if "error" in res:
                return res
            if "delete" in res:
                removed = self.fw.remove_seq(res["delete"])
                if not removed:
                    return {"error": f"% Sequence number {res['delete']} does not exist in ACL CAMPUS_EDGE"}
                r = removed[0]
                self.fw_log.appendleft({"t": self.t, "action": "removed", "by": "admin (rule editor)", "ip": "",
                                        "src": "-", "threat": f"Line {r.seq} deleted by hand", "family": "",
                                        "conf": None, "why": f"Administrator typed  no {r.seq}",
                                        "rule": r.cisco(), "commands": self.fw.ios_commands([r], remove=True)})
                return {"ok": True, "removed": r.cisco(), "commands": self.fw.ios_commands([r], remove=True)}
            rule, err = self.fw.add_manual(res["rule"])
            if err:
                return {"error": err}
            rule.created = self.t
            cmds = ["R1-CORE# configure terminal", f"R1-CORE(config)# ip access-list extended {self.fw.ACL_NAME}",
                    f"R1-CORE(config-ext-nacl)# {rule.cisco()}", "R1-CORE(config-ext-nacl)# end",
                    f"R1-CORE# show access-lists {self.fw.ACL_NAME}"]
            self.fw_log.appendleft({"t": self.t, "action": "added", "by": "admin (rule editor)", "ip": "",
                                    "src": "-", "threat": f"Manual rule: {rule.action} {rule.proto}", "family": "",
                                    "conf": None, "why": "Typed by the administrator" +
                                    (f" (no sequence number given, so IOS appended it as line {rule.seq})" if res.get("auto_seq") else ""),
                                    "rule": rule.cisco(), "commands": cmds})
            return {"ok": True, "rule": rule.cisco(), "seq": rule.seq, "commands": cmds}

    def _rule_added(self, rule, ip, threat, family, conf, why, by="AI"):
        node = self.topo.by_ip.get(ip)
        self.fw_log.appendleft({
            "t": self.t, "action": "added", "by": by, "ip": ip,
            "src": node.label if node else ip, "threat": threat, "family": family,
            "conf": conf, "why": why, "rule": rule.cisco(),
            "commands": self.fw.ios_commands([rule]),
        })
        for inc in self.incidents:
            if inc["src_ip"] == ip and inc["blocked"] is None and inc["stopped"] is None:
                inc["blocked"] = self.t
            for ch in inc.get("ip_changes", []):
                if ch["new"] == ip and ch["caught"] is None:
                    ch["caught"] = self.t
                    gap = self.t - ch["t"]
                    self.event("ip", f"AI caught {node.label if node else ip} again on its new IP {ip} "
                                     + (f"{gap:.0f} s after the change" if gap >= 1 else "within 1 s of the change"))

    def release(self, ip):
        with self.lock:
            self.per_src.pop(ip, None)
            removed = self.fw.release(ip)
            if removed:
                node = self.topo.by_ip.get(ip)
                self.fw_log.appendleft({
                    "t": self.t, "action": "removed", "by": "admin", "ip": ip,
                    "src": node.label if node else ip, "threat": "Rule released", "family": "",
                    "conf": None, "why": "Administrator removed the AI rule(s) - host trusted again",
                    "rule": "; ".join(r.cisco() for r in removed),
                    "commands": self.fw.ios_commands(removed, remove=True),
                })
            return bool(removed)

    # ------------------------------------------------------------------ one second
    def step(self):
        with self.lock:
            t = self.t
            self.topo.stp_tick(t)
            for when, text in self.topo.stp_log:
                if when == t and not any(e["text"] == text and e["t"] == t for e in self.events):
                    self.event("stp", text)
            conns = traffic.normal_traffic(t, self.topo, self.profiles)
            for a in list(self.attacks.values()):
                conns += traffic.attack_traffic(t, a, self.topo, self.profiles)
            # a device that lost its Wi-Fi association cannot send anything
            conns = [c for c in conns if c["src"] not in self.topo.wifi_down]
            conns.sort(key=lambda c: c["time"])

            # expire half-open connections on the web server
            while self.backlog and self.backlog[0] <= t:
                self.backlog.popleft()

            web_load = 0.0
            legit_ok = legit_fail = 0
            to_classify = []
            for c in conns:
                inc = self._incident(c)
                if inc:
                    inc["attempts"] += 1
                self.recent.append(c)
                path = self.topo.path(c["src"], c["dst"])
                if not path:                               # no working path: the frames are lost
                    full = self.topo.full_path(c["src"], c["dst"])
                    k = self.topo.break_index(full)
                    c["path"] = full
                    c["lost_k"] = k
                    c["lost_at"] = (full[k], full[k + 1]) if k is not None else None
                    c["lost_reason"] = ("Lost: cable down between " + self.topo.nodes[full[k]].label + " and "
                                        + self.topo.nodes[full[k + 1]].label) if c["lost_at"] else "Lost: no path"
                    c["outcome"], c["rule"] = "lost", "-"
                    _no_session(c)
                    if c["protocol_type"] == "tcp":
                        c["flag"] = "S0"
                    if c["dst"] == "web" and c["label"] == "normal" and c["protocol_type"] == "tcp":
                        legit_fail += 1
                    continue
                c["path"] = path
                zs, zd = self.topo.nodes[c["src"]].zone, self.topo.nodes[c["dst"]].zone
                if zs == zd and zs != "internet":
                    # same VLAN: the frame never reaches the router, so the ACL is not involved.
                    # The guest Wi-Fi has AP client isolation: guests cannot reach each other.
                    allowed, rule = zs != "guest", None
                    c["rule"] = "AP isolation" if zs == "guest" else "switched"
                else:
                    allowed, rule = self.fw.check(c["src_ip"], c["dst_ip"], c["protocol_type"], c["dport"])
                    c["rule"] = rule.seq if rule else "implicit"
                if not allowed:
                    by_ai = rule is not None and rule.origin == "AI"
                    c["outcome"] = "blocked by AI" if by_ai else "denied by ACL"
                    _no_session(c)                     # nothing came back: no reply, no login
                    if c["protocol_type"] == "tcp":
                        c["flag"] = "REJ"
                    if by_ai:
                        self.totals["blocked_by_ai"] += 1
                        if inc:
                            inc["blocked_attempts"] += 1
                        continue          # dropped at the edge, nothing more to analyse
                    self.totals["denied_by_acl"] += 1
                else:
                    c["outcome"] = "delivered"
                    if inc:
                        inc["reached"] += 1
                    web_load += self._deliver(c, inc)
                    if c["dst"] == "web" and c["label"] == "normal" and c["protocol_type"] == "tcp":
                        if c["outcome"] == "failed":
                            legit_fail += 1
                        else:
                            legit_ok += 1
                self.fx.add(c)
                to_classify.append(c)
                if self.capture is not None:
                    self.capture.append(c)

            # smoothed load (servers do not recover instantly)
            self.web_load_prev = 0.6 * self.web_load_prev + 0.4 * web_load
            self.totals["conns"] += len(conns)
            self.totals["legit_web_ok"] += legit_ok
            self.totals["legit_web_fail"] += legit_fail
            for inc in self.incidents:
                if inc["stopped"] is None and inc["type"] in ("syn_flood", "icmp_flood"):
                    inc["legit_failures"] += legit_fail

            self._run_ai(to_classify)
            self._record_series(conns, legit_ok, legit_fail, web_load)
            self._measure_links(conns)
            self._build_animation(conns)
            self.t += 1.0
        if self.on_step:
            self.on_step()

    # ------------------------------------------------------------------ servers
    def _deliver(self, c, inc):
        """What the destination server does with a connection. Returns web load units."""
        load = 0.0
        if c["dst"] == "web":
            if c["pool"] == "neptune":                      # SYN with no final ACK
                if len(self.backlog) < SYN_BACKLOG:
                    self.backlog.append(c["time"] + SYN_TIMEOUT)
                load = 0.3
            elif c["pool"] == "smurf":
                load = 3.0                                   # big ICMP packets: CPU + bandwidth
            else:
                load = 1.0
                if c["label"] == "normal" and c["protocol_type"] == "tcp":
                    queue_full = len(self.backlog) >= SYN_BACKLOG
                    overload = self.web_load_prev > WEB_CAPACITY
                    p_ok = 1.0 if not overload else WEB_CAPACITY / self.web_load_prev
                    if queue_full or random.random() > p_ok:
                        c["outcome"] = "failed"
                        _no_session(c)
                        c["flag"], c["src_bytes"] = "S0", 0
        if c["pool"] == "guess_passwd":
            self.failed_logins += 1
            if self.failed_logins >= CRACK_AFTER and not self.cracked:
                self.cracked = True
                if inc:
                    inc["cracked"] = self.t
        if inc and c["pool"] in ("portsweep", "satan"):
            dst = self.topo.nodes[c["dst"]]
            if c["dport"] in dst.services:
                inc["discovered"].add(f"{dst.label}:{c['dport']}")
        if inc and c["pool"] == "ipsweep":
            inc["discovered"].add(self.topo.nodes[c["dst"]].label)
        return load

    def _incident(self, c):
        if c["attack_id"] is None:
            return None
        for inc in self.incidents:
            if inc["id"] == c["attack_id"]:
                return inc
        return None

    # ------------------------------------------------------------------ AI
    def _run_ai(self, recs):
        for r in recs:
            r["ai"] = None
        if self.mode == "off" or not recs or self.detector is None:
            return
        pred, conf, fam = self.detector.classify(recs)
        flagged_total = 0
        for r, p, c, f in zip(recs, pred, conf, fam):
            r["ai"] = {"attack": int(p), "conf": float(c), "family": str(f)}
            truth = r["label"] != "normal"
            key = ("T" if p == truth else "F") + ("P" if p else "N")
            self.conf[key] += 1
            q = self.per_src[r["src_ip"]]
            q.append((r["time"], int(p), float(c), str(f), r["src"],
                      r["protocol_type"], r["dst_ip"], r["dport"]))
            flagged_total += p
            self.log.append(self._log_row(r))
        self._respond()

    def _respond(self):
        now = self.t + 1
        stats = {}
        total_flagged = 0
        for ip, q in list(self.per_src.items()):
            while q and now - q[0][0] > BLOCK_WINDOW:
                q.popleft()
            if not q:
                del self.per_src[ip]
                continue
            flagged = [x for x in q if x[1]]
            total_flagged += len(flagged)
            stats[ip] = (q, flagged)

        for ip, (q, flagged) in stats.items():
            if not flagged:
                continue
            fams = defaultdict(int)
            for x in flagged:
                fams[x[3]] += 1
            family = max(fams, key=fams.get)
            mean_conf = sum(x[2] for x in flagged) / len(flagged)
            node = self.topo.nodes[q[-1][4]]
            # throttle alerts: one per source+family every 3 seconds
            if self.t - self._last_alert.get((ip, family), -99) >= 3:
                self._last_alert[(ip, family)] = self.t
                self.alerts.appendleft({
                    "t": self.t, "src": node.label, "ip": ip, "family": family,
                    "count": len(flagged), "conf": round(mean_conf, 3),
                    "action": "alert", "id": f"{ip}-{self.t}",
                })
                for inc in self.incidents:
                    if inc["src_ip"] == ip and inc["first_detect"] is None and inc["stopped"] is None:
                        inc["first_detect"] = self.t
                    for ch in inc.get("ip_changes", []):
                        if ch["new"] == ip and ch["detected"] is None:
                            ch["detected"] = self.t
            decisive = (len(flagged) >= BLOCK_MIN_FLAGGED
                        and len(flagged) / len(q) >= BLOCK_MIN_FRACTION
                        and len(flagged) / max(total_flagged, 1) >= BLOCK_MIN_SHARE
                        and mean_conf >= BLOCK_MIN_CONF)
            if not decisive:
                continue
            spec = self._threat_rule(family, flagged, node, mean_conf)
            if self.fw.has_rule(f"{ip}/32", spec["dst"], spec["proto"], spec["ports"]):
                continue
            if self.mode == "ips":
                rule = self.fw.add_ai_rule(ip, spec["dst"], spec["proto"], spec["ports"], spec["remark"], self.t)
                if rule:
                    self._rule_added(rule, ip, spec["threat"], family, round(mean_conf, 3), spec["why"])
                    self.alerts.appendleft({"t": self.t, "src": node.label, "ip": ip, "family": family,
                                            "count": len(flagged), "conf": round(mean_conf, 3),
                                            "action": "blocked", "threat": spec["threat"],
                                            "rule": rule.cisco(), "id": f"{ip}-blk-{self.t}"})
            elif self.mode == "ids" and ip not in self.recommend:
                from firewall import Rule
                preview = Rule("N", "deny", f"{ip}/32", spec["dst"], spec["proto"], spec["ports"], spec["remark"])
                self.recommend[ip] = {"ip": ip, "src": node.label, "family": family,
                                      "conf": round(mean_conf, 3), "reason": spec["why"],
                                      "rule": preview.cisco(), **spec}

    def _threat_rule(self, family, flagged, node, conf):
        """Turn what the AI saw into ONE precise firewall condition.

        flagged rows: (time, pred, conf, family, src_id, proto, dst_ip, dport)
        """
        from firewall import ANY
        protos = defaultdict(int)
        dsts, ports = set(), set()
        for x in flagged:
            protos[x[5]] += 1
            dsts.add(x[6])
            ports.add(x[7])
        proto = max(protos, key=protos.get)
        n = len(flagged)
        if family == "Probe" or len(dsts) > 2 or len(ports) > 4:
            threat = "Reconnaissance (port scan / ping sweep)"
            dst, p, pts = ANY, "ip", ()
            why = (f"{node.label} touched {len(dsts)} host(s) on {len(ports)} different port(s) in "
                   f"{BLOCK_WINDOW} s - an attacker mapping the network. Isolate the host completely.")
        elif family == "DoS" and proto == "icmp":
            threat = "ICMP (ping) flood"
            dst, p, pts = ANY, "icmp", ()
            why = (f"{n} oversized ICMP packets in {BLOCK_WINDOW} s from {node.label}. "
                   "Drop ICMP from this host only; its other traffic is unaffected.")
        elif family == "DoS":
            target = next(iter(dsts)) if len(dsts) == 1 else None
            threat = "SYN flood (half-open TCP connections)"
            dst, p, pts = (f"{target}/32" if target else ANY), "tcp", ()
            why = (f"{n} TCP SYNs with no handshake completion (high serror_rate) from {node.label}. "
                   "Drop TCP from this host to the victim before it fills the server's connection queue.")
        else:
            target = next(iter(dsts)) if len(dsts) == 1 else None
            threat = "Password brute force (remote login guessing)"
            dst, p = (f"{target}/32" if target else ANY), "tcp"
            pts = tuple(sorted(ports))[:4]
            why = (f"{n} failed logins (num_failed_logins > 0) from {node.label} to "
                   f"port(s) {', '.join(map(str, pts))}. Block login ports from this host.")
        remark = f"AI {threat.split(' (')[0]} from {node.label} {conf:.0%} sure"
        return {"threat": threat, "dst": dst, "proto": p, "ports": pts, "remark": remark, "why": why}

    def _log_row(self, r):
        n = self.topo.nodes
        return {
            "t": round(r["time"], 2), "src": n[r["src"]].label, "dst": n[r["dst"]].label,
            "proto": r["protocol_type"], "service": r["service"], "flag": r["flag"],
            "bytes": int(r["src_bytes"]), "count": r["count"], "serror": r["serror_rate"],
            "rerror": r["rerror_rate"], "diff_srv": r["diff_srv_rate"],
            "failed_logins": int(r["num_failed_logins"]),
            "truth": r["label"], "outcome": r["outcome"],
            "ai": "ATTACK" if r["ai"]["attack"] else "normal",
            "family": r["ai"]["family"], "conf": round(r["ai"]["conf"], 3),
        }

    # ------------------------------------------------------------------ metrics
    def _record_series(self, conns, ok, fail, web_load):
        normal = sum(1 for c in conns if c["label"] == "normal")
        attack = len(conns) - normal
        ai_blocked = sum(1 for c in conns if c.get("outcome") == "blocked by AI")
        health = 100.0 if ok + fail == 0 else 100.0 * ok / (ok + fail)
        load_ratio = web_load / WEB_CAPACITY
        latency = 30 * (1 + load_ratio ** 2) + (900 if len(self.backlog) >= SYN_BACKLOG else 0)
        self.series.append({"t": self.t, "normal": normal, "attack": attack, "ai_blocked": ai_blocked,
                            "health": round(health, 1), "latency": round(min(latency, 3000)),
                            "backlog": len(self.backlog), "web_load": round(web_load, 1)})
        self.long.append(self.series[-1])

    def _traversed(self, c):
        """The part of the path a connection actually travelled."""
        path = c.get("path") or []
        if c["outcome"] == "lost":
            k = c.get("lost_k")
            return path[: k + 1] if k is not None else path[:1]
        stop, _ = netops.drop_point(self.topo, c)
        if stop and stop in path:
            return path[: path.index(stop) + 1]
        return path

    def _measure_links(self, conns):
        """Bandwidth of every cable in this second (Mbps per direction), smoothed."""
        acc = defaultdict(lambda: [0, 0])
        for c in conns:
            up, down = netops.wire_bytes(c)
            p = self._traversed(c)
            for i in range(len(p) - 1):
                k = lkey(p[i], p[i + 1])
                d = 0 if self.topo.links[k]["a"] == p[i] else 1
                acc[k][d] += up
                acc[k][1 - d] += down
        for k, l in self.topo.links.items():
            ab, ba = (x * 8 / 1e6 for x in acc.get(k, (0, 0)))
            old = self.link_load.get(k, {"ab": 0.0, "ba": 0.0})
            ab = 0.5 * old["ab"] + 0.5 * ab
            ba = 0.5 * old["ba"] + 0.5 * ba
            self.link_load[k] = {"ab": ab, "ba": ba, "util": max(ab, ba) / l["cap"]}

    def _build_animation(self, conns):
        normal = [c for c in conns if c["label"] == "normal"]
        attack = [c for c in conns if c["label"] != "normal"]
        if len(normal) > 16:          # make sure the few lost packets are visible when a cable is cut
            lost = [c for c in normal if c["outcome"] == "lost"][:4]
            normal = lost + [c for c in normal if c["outcome"] != "lost"]
        sample = (normal[:4] if normal and normal[0]["outcome"] == "lost" else []) + \
            random.sample(normal, min(len(normal), 16)) + random.sample(attack, min(len(attack), 22))
        sample = list({id(c): c for c in sample}.values())
        anim = []
        for c in sample:
            path = self._traversed(c)
            if c["outcome"] == "lost" and c.get("lost_at"):
                path = path + [c["lost_at"][1]]            # travels up to the broken cable
            kind = ("blocked" if c["outcome"] in ("denied by ACL", "blocked by AI")
                    else "lost" if c["outcome"] == "lost"
                    else "attack" if c["label"] != "normal"
                    else "failed" if c["outcome"] == "failed" else "normal")
            anim.append({"path": path, "kind": kind, "delay": round(c["time"] - self.t, 2),
                         "svc": c.get("service", ""), "proto": c.get("protocol_type", ""),
                         "flagged": bool(c.get("ai") and c["ai"]["attack"]), "cid": c["id"]})
        self.anim = anim

    def kpis(self):
        c = self.conf
        tp, fp, fn, tn = c["TP"], c["FP"], c["FN"], c["TN"]
        total = tp + fp + fn + tn
        last = self.series[-1] if self.series else {}
        recent = list(self.series)[-10:]
        health = (sum(s["health"] for s in recent) / len(recent)) if recent else 100
        return {
            "accuracy": round((tp + tn) / total, 4) if total else None,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "fpr": round(fp / (fp + tn), 4) if fp + tn else None,
            "classified": total, "confusion": c,
            "conns_per_sec": (last.get("normal", 0) + last.get("attack", 0)),
            "attack_per_sec": last.get("attack", 0),
            "web_health": round(health, 1), "latency": last.get("latency", 30),
            "quarantined": len(self.fw.quarantined()), "cracked": self.cracked,
            "failed_logins": self.failed_logins, "totals": self.totals,
        }

    def summary(self):
        """Damage report since the last reset - used for the AI on / AI off comparison."""
        t = self.totals
        att = sum(i["attempts"] for i in self.incidents)
        reached = sum(i["reached"] for i in self.incidents)
        served = t["legit_web_ok"] + t["legit_web_fail"]
        recent = list(self.series)[-5:]
        return {
            "attack_conns": att, "attack_reached": reached,
            "attack_reached_pct": round(100 * reached / att, 1) if att else 0,
            "users_failed": t["legit_web_fail"],
            "users_served_pct": round(100 * t["legit_web_ok"] / served, 1) if served else 100,
            "health_now": round(sum(s["health"] for s in recent) / len(recent), 1) if recent else 100,
            "discovered": sum(len(i["discovered"]) for i in self.incidents),
            "failed_logins": self.failed_logins, "cracked": self.cracked,
            "ai_rules": sum(1 for r in self.fw.rules if r.origin == "AI"),
        }

    # ------------------------------------------------------------------ dashboard data
    def node_status(self):
        q = self.fw.quarantined()
        attacking = {self.attacks[a]["src"] for a in self.attacks}
        status = {}
        last = self.series[-1] if self.series else {}
        for n in self.topo.nodes.values():
            s = "ok"
            if n.id in getattr(self.topo, "unplugged", ()):
                s = "unplugged"
            elif n.id in self.topo.wifi_down:
                s = "disconnected"
            elif n.is_host and n.zone != "internet" and not n.ip:
                s = "noip"
            elif n.is_host and n.zone not in ("internet",) and not self.topo.path(n.id, "r1"):
                s = "offline"
            elif n.ip in q:
                s = "quarantined"
            elif n.id in attacking:
                s = "attacking"
            elif n.id == "web" and (last.get("health", 100) < 60):
                s = "down"
            elif n.id == "web" and (last.get("health", 100) < 95 or last.get("web_load", 0) > WEB_CAPACITY):
                s = "stressed"
            elif n.id == "files" and self.cracked:
                s = "breached"
            status[n.id] = s
        return status

    def snapshot(self):
        with self.lock:
            inc = []
            for i in self.incidents:
                d = dict(i)
                d["discovered"] = sorted(i["discovered"])[:12]
                d["n_discovered"] = len(i["discovered"])
                d["detect_delay"] = None if i["first_detect"] is None else i["first_detect"] - i["start"]
                d["block_delay"] = None if i["blocked"] is None else i["blocked"] - i["start"]
                d["active"] = i["id"] in self.attacks
                d["ip_changes"] = [dict(x) for x in i.get("ip_changes", [])]
                inc.append(d)
            return {
                "t": self.t, "running": self.running, "speed": self.speed, "mode": self.mode,
                "status": self.node_status(), "anim": self.anim,
                "series": list(self.series), "kpis": self.kpis(),
                "alerts": list(self.alerts)[:25], "incidents": inc[::-1],
                "rules": self.fw.to_list(), "log": list(self.log)[::-1][:25],
                "recommend": list(self.recommend.values()),
                "fw_log": list(self.fw_log), "summary": self.summary(),
                "attacks": [dict(a) for a in self.attacks.values()],
                "net": self.net_state(),
            }

    def net_state(self):
        """Live state of cables, Wi-Fi and addresses for the map."""
        links = []
        for k, l in self.topo.links.items():
            ld = self.link_load.get(k, {"ab": 0, "ba": 0, "util": 0})
            links.append({"a": l["a"], "b": l["b"], "cap": l["cap"], "ab": round(ld["ab"], 3),
                          "ba": round(ld["ba"], 3), "util": round(ld["util"], 3), "cut": l["cut"], "cable": l["cable"], "need": l["need"],
                          "up": self.topo.usable(l["a"], l["b"]),
                          "stp": self.topo.stp.get(k, {}).get("state")})
        return {"links": links, "wifi": self.topo.wifi_info(), "events": list(self.events)[:12],
                "ips": {n.id: n.ip for n in self.topo.nodes.values() if n.ip},
                "backlog": len(self.backlog), "backlog_max": SYN_BACKLOG}
