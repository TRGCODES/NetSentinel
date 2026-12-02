"""
firewall.py - A Cisco-style Access Control List (ACL) engine, written from scratch.

How it works (same as a real Cisco router / firewall):
  * Rules are checked from the TOP down.
  * The FIRST rule that matches decides: permit or deny.
  * If no rule matches, the packet is dropped (the invisible "implicit deny").
  * Every rule keeps a hit counter, like "show access-lists" on Cisco.

The AI adds its quarantine rules at the very top (sequence 1-9), exactly like
an administrator would insert "5 deny ip host 192.168.30.22 any" on a router.
"""
from dataclasses import dataclass
from ipaddress import ip_address, ip_network

ANY = "any"


@dataclass
class Rule:
    seq: int
    action: str            # "permit" or "deny"
    src: str               # "any", "192.168.30.0/24" or "192.168.30.22/32"
    dst: str
    proto: str = "ip"      # ip (= anything) / tcp / udp / icmp
    ports: tuple = ()      # destination ports; empty = all ports
    remark: str = ""
    origin: str = "static"  # "static" (admin's policy), "AI" or "manual" (typed in the rule editor)
    hits: int = 0
    created: float = 0.0
    port_op: str = "eq"     # eq / range / gt / lt  (how "ports" is compared)

    def port_ok(self, port):
        if not self.ports:
            return True
        if self.port_op == "range":
            return self.ports[0] <= port <= self.ports[1]
        if self.port_op == "gt":
            return port > self.ports[0]
        if self.port_op == "lt":
            return port < self.ports[0]
        return port in self.ports

    def matches(self, src_ip, dst_ip, proto, port):
        if self.proto != "ip" and self.proto != proto:
            return False
        if not self.port_ok(port):
            return False
        return _in(src_ip, self.src) and _in(dst_ip, self.dst)

    def cisco(self):
        """Show the rule the way Cisco IOS would print it."""
        def addr(a):
            if a == ANY:
                return "any"
            net = ip_network(a)
            if net.prefixlen == 32:
                return f"host {net.network_address}"
            return f"{net.network_address} {net.hostmask}"
        port = ""
        if self.ports:
            port = f" {self.port_op} " + " ".join(str(p) for p in self.ports)
        return f"{self.seq} {self.action} {self.proto} {addr(self.src)} {addr(self.dst)}{port}"


def _in(ip, spec):
    return spec == ANY or ip_address(ip) in ip_network(spec)


CAMPUS = "192.168.0.0/16"
STAFF, SERVERS, GUEST, FINANCE = ("192.168.10.0/24", "192.168.20.0/24",
                                  "192.168.30.0/24", "192.168.40.0/24")
WEB, DNS, MAIL, FILES = ("192.168.20.11/32", "192.168.20.10/32",
                         "192.168.20.12/32", "192.168.20.13/32")


def default_policy():
    """The campus security policy that the network administrator wrote."""
    return [
        Rule(10, "permit", ANY, WEB, "tcp", (80, 443), "Public website / campus portal for everyone"),
        Rule(15, "permit", ANY, WEB, "icmp", (), "Allow ping to the web server (uptime monitoring)"),
        Rule(20, "permit", ANY, MAIL, "tcp", (25,), "E-mail delivery"),
        Rule(30, "permit", CAMPUS, DNS, "udp", (53,), "DNS for campus devices"),
        Rule(40, "permit", STAFF, ANY, "ip", (), "Staff (IT) may reach everything"),
        Rule(50, "permit", FINANCE, SERVERS, "tcp", (21, 20, 25, 80), "Finance uses file, mail and web servers"),
        Rule(60, "deny", GUEST, CAMPUS, "ip", (), "Guests may NOT reach any other campus LAN"),
        Rule(70, "deny", ANY, FINANCE, "ip", (), "Nobody else may open connections to Finance"),
        Rule(80, "permit", CAMPUS, ANY, "ip", (), "Campus devices may browse the Internet"),
        Rule(90, "deny", ANY, CAMPUS, "ip", (), "Block all other inbound traffic from the Internet"),
    ]


class Firewall:
    def __init__(self):
        self.rules = default_policy()
        self.implicit_deny_hits = 0

    def check(self, src_ip, dst_ip, proto, port):
        """Return (allowed: bool, rule or None)."""
        for rule in self.rules:
            if rule.matches(src_ip, dst_ip, proto, port):
                rule.hits += 1
                return rule.action == "permit", rule
        self.implicit_deny_hits += 1
        return False, None

    def evaluate(self, src_ip, dst_ip, proto, port):
        """Same decision as check() but without touching the hit counters
        (used by ping, traceroute and the VLAN isolation test)."""
        for rule in self.rules:
            if rule.matches(src_ip, dst_ip, proto, port):
                return rule.action == "permit", rule
        return False, None

    # ---------------- rules typed by the administrator ----------------
    def add_manual(self, rule):
        """Insert a rule parsed from a typed Cisco line. Returns (rule, error)."""
        if any(r.seq == rule.seq for r in self.rules):
            return None, f"% Duplicate sequence number {rule.seq}"
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r.seq)
        return rule, None

    def remove_seq(self, seq):
        removed = [r for r in self.rules if r.seq == seq]
        self.rules = [r for r in self.rules if r.seq != seq]
        return removed

    def next_seq(self):
        return (max(r.seq for r in self.rules) // 10 + 1) * 10 if self.rules else 10

    # ---------------- AI rules ----------------
    # The AI never edits the admin's rules. It inserts NEW deny lines at the top
    # of the ACL (sequence 1-9), so they are checked before everything else.
    ACL_NAME = "CAMPUS_EDGE"

    def quarantined(self):
        """IPs that have at least one AI rule against them."""
        return {r.src.split("/")[0] for r in self.rules if r.origin == "AI"}

    def has_rule(self, src, dst, proto, ports):
        return any(r.origin == "AI" and r.src == src and r.dst == dst and r.proto == proto
                   and tuple(r.ports) == tuple(ports) for r in self.rules)

    def add_ai_rule(self, src_ip, dst, proto, ports, remark, now):
        """Insert one threat-specific deny rule. Returns the Rule or None."""
        src = f"{src_ip}/32"
        if self.has_rule(src, dst, proto, ports):
            return None
        used = {r.seq for r in self.rules}
        seq = next((s for s in range(1, 10) if s not in used), None)
        if seq is None:
            return None
        rule = Rule(seq, "deny", src, dst, proto, tuple(ports), remark, "AI", 0, now)
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r.seq)
        return rule

    def quarantine(self, ip, reason, now):
        """Full isolation of one host (used for scans and by the administrator)."""
        return self.add_ai_rule(ip, ANY, "ip", (), reason, now)

    def release(self, ip):
        removed = [r for r in self.rules if r.origin == "AI" and r.src == f"{ip}/32"]
        self.rules = [r for r in self.rules if r not in removed]
        return removed

    @classmethod
    def ios_commands(cls, rules, remove=False):
        """The exact Cisco IOS commands an engineer would type for these rules."""
        cmds = ["R1-CORE# configure terminal",
                f"R1-CORE(config)# ip access-list extended {cls.ACL_NAME}"]
        for r in rules:
            if remove:
                cmds.append(f"R1-CORE(config-ext-nacl)# no {r.seq}")
            else:
                cmds.append(f"R1-CORE(config-ext-nacl)# remark {r.remark[:90]}")
                cmds.append(f"R1-CORE(config-ext-nacl)# {r.cisco()}")
        cmds += ["R1-CORE(config-ext-nacl)# end",
                 f"R1-CORE# show access-lists {cls.ACL_NAME}"]
        return cmds

    def to_list(self):
        rows = [{"seq": r.seq, "action": r.action, "cisco": r.cisco(), "remark": r.remark,
                 "origin": r.origin, "hits": r.hits, "src": r.src} for r in self.rules]
        rows.append({"seq": "-", "action": "deny", "cisco": "deny ip any any (implicit)",
                     "remark": "Anything not permitted above is dropped", "origin": "static",
                     "hits": self.implicit_deny_hits, "src": ""})
        return rows
