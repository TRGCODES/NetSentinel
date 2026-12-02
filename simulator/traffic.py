"""
traffic.py - Generates the connections that flow through the simulated network.

Two kinds of traffic:
  * NORMAL behaviour of each device (web browsing, DNS, e-mail, file transfer)
  * ATTACKS launched from the dashboard (port scan, ping sweep, SYN flood,
    ICMP flood, password brute force)

Each connection gets realistic "basic" and "content" values (bytes sent,
failed logins, ...) by sampling a REAL connection of the same kind from the
NSL-KDD training data. The network (firewall + servers) then decides what
actually happens to it, and features.py computes the traffic statistics.
Every connection also keeps its true label (ground truth) so the dashboard can
measure how often the AI is right.
"""
import random

import numpy as np

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
from data_loader import load_train  # noqa: E402

CONTENT_COLS = ["duration", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
                "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted",
                "num_root", "num_file_creations", "num_shells", "num_access_files",
                "num_outbound_cmds", "is_host_login", "is_guest_login"]

PORT_SERVICE = {20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain_u",
                80: "http", 110: "pop_3", 143: "imap4", 443: "http_443", 3306: "sql_net"}

# ------------------------------------------------------------------ profiles
# (pool name) -> (label filter, protocol, service filter, flag filter)
POOL_SPECS = {
    "http":      ("normal", "tcp", "http", "SF"),
    "dns":       ("normal", "udp", "domain_u", "SF"),
    "smtp":      ("normal", "tcp", "smtp", "SF"),
    "ftp_data":  ("normal", "tcp", "ftp_data", "SF"),
    "ftp":       ("normal", "tcp", "ftp", "SF"),
    "ping":      ("normal", "icmp", "eco_i", "SF"),
    "neptune":   ("neptune", "tcp", None, "S0"),
    "portsweep": ("portsweep", "tcp", None, None),
    "satan":     ("satan", "tcp", None, "REJ"),
    "ipsweep":   ("ipsweep", "icmp", "eco_i", None),
    "smurf":     ("smurf", "icmp", "ecr_i", None),
    "guess_passwd": ("guess_passwd", "tcp", "telnet", None),
}


class Profiles:
    """Pools of real NSL-KDD connections, used as templates."""

    def __init__(self, seed=7):
        df = load_train()
        self.rng = np.random.default_rng(seed)
        self.pools = {}
        for name, (label, proto, service, flag) in POOL_SPECS.items():
            m = (df["label"] == label) & (df["protocol_type"] == proto)
            if service:
                m &= df["service"] == service
            if flag:
                m &= df["flag"] == flag
            pool = df.loc[m, CONTENT_COLS + ["flag"]]
            self.pools[name] = (pool[CONTENT_COLS].to_numpy(), pool["flag"].to_numpy())

    def sample(self, name):
        values, flags = self.pools[name]
        i = self.rng.integers(len(values))
        return dict(zip(CONTENT_COLS, values[i].tolist())), flags[i]


# ------------------------------------------------------------------ connections
_conn_id = 0


def new_conn(t, src, dst, proto, dport, pool, profiles, label="normal", family="normal",
             attack_id=None, sport=None):
    global _conn_id
    _conn_id += 1
    content, flag = profiles.sample(pool)
    return {
        "id": _conn_id, "time": t, "src": src.id, "dst": dst.id,
        "src_ip": src.ip, "dst_ip": dst.ip, "protocol_type": proto, "dport": dport,
        "sport": sport if sport is not None else random.randint(1024, 65535),
        "service": PORT_SERVICE.get(dport, "private") if proto != "icmp" else (
            "ecr_i" if pool == "smurf" else "eco_i"),
        "flag": flag, "pool": pool, "label": label, "family": family,
        "attack_id": attack_id, **content,
    }


# ------------------------------------------------------------------ normal life
def normal_traffic(t, topo, profiles, rng=random):
    """About 20 connections per second of everyday campus activity."""
    N = topo.nodes
    conns = []

    def emit(src, dst, proto, port, pool, rate):
        n = np.random.poisson(rate)
        for _ in range(n):
            conns.append(new_conn(t + rng.random(), src, dst, proto, port, pool, profiles))

    for h in topo.hosts("staff"):
        emit(h, N["dns"], "udp", 53, "dns", 0.25)
        emit(h, rng.choice([N["web"], N["inet_srv"]]), "tcp", 80, "http", 0.5)
        emit(h, N["mail"], "tcp", 25, "smtp", 0.12)
        emit(h, N["files"], "tcp", 20, "ftp_data", 0.15)
        emit(h, N["files"], "tcp", 21, "ftp", 0.05)
    for h in topo.hosts("finance"):
        emit(h, N["dns"], "udp", 53, "dns", 0.2)
        emit(h, rng.choice([N["web"], N["inet_srv"]]), "tcp", 80, "http", 0.35)
        emit(h, N["mail"], "tcp", 25, "smtp", 0.1)
        emit(h, N["files"], "tcp", 20, "ftp_data", 0.12)
    for h in topo.hosts("guest"):
        emit(h, N["dns"], "udp", 53, "dns", 0.2)
        emit(h, rng.choice([N["web"], N["inet_srv"], N["inet_srv"]]), "tcp", 80, "http", 0.4)
    # Visitors from the Internet using the campus website, and incoming e-mail
    emit(N["inet_users"], N["web"], "tcp", 80, "http", 5.0)
    emit(N["inet_users"], N["mail"], "tcp", 25, "smtp", 0.3)
    # Monitoring service pinging the web server
    emit(N["inet_users"], N["web"], "icmp", 0, "ping", 0.2)
    return conns


# ------------------------------------------------------------------ attacks
ATTACKS = {
    "port_scan": {
        "name": "Port Scan", "family": "Probe", "label": "portsweep",
        "what": "The attacker knocks on hundreds of ports to find which services are open.",
        "default_src": "g_laptop", "default_dst": "web", "rate": 40,
    },
    "ping_sweep": {
        "name": "Ping Sweep", "family": "Probe", "label": "ipsweep",
        "what": "The attacker pings every address to discover which devices are alive.",
        "default_src": "g_laptop", "default_dst": "*", "rate": 12,
    },
    "syn_flood": {
        "name": "SYN Flood (DoS)", "family": "DoS", "label": "neptune",
        "what": "Hundreds of half-open TCP connections per second exhaust the web server.",
        "default_src": "hacker", "default_dst": "web", "rate": 260,
    },
    "icmp_flood": {
        "name": "ICMP Flood (DoS)", "family": "DoS", "label": "smurf",
        "what": "A storm of large ping packets overloads the target's CPU and link.",
        "default_src": "hacker", "default_dst": "web", "rate": 220,
    },
    "brute_force": {
        "name": "Password Brute-Force", "family": "R2L", "label": "guess_passwd",
        "what": "A hacked staff PC tries thousands of passwords on the file server's login.",
        "default_src": "staff2", "default_dst": "files", "rate": 4,
    },
}


def attack_traffic(t, attack, topo, profiles, rng=random):
    """Connections produced in one second by one running attack."""
    spec = ATTACKS[attack["type"]]
    src = topo.nodes[attack["src"]]
    conns = []
    rate = spec["rate"] * attack.get("rate_mult", 1.0)
    kind = attack["type"]

    def mk(dst, proto, port, pool, sport=None):
        return new_conn(t + rng.random(), src, dst, proto, port, pool, profiles,
                        spec["label"], spec["family"], attack["id"], sport)

    if kind == "port_scan":
        dst = topo.nodes[attack["dst"]]
        for _ in range(np.random.poisson(rate)):
            attack["cursor"] = attack.get("cursor", 0) + 1
            port = attack["cursor"] % 1024 or 1
            conns.append(mk(dst, "tcp", port, rng.choice(["portsweep", "satan"]), sport=attack["id"] * 7 + 40000))
    elif kind == "ping_sweep":
        targets = [n for n in topo.hosts() if n.zone != "internet" and n.id != src.id]
        for _ in range(np.random.poisson(rate)):
            attack["cursor"] = attack.get("cursor", 0) + 1
            dst = targets[attack["cursor"] % len(targets)]
            conns.append(mk(dst, "icmp", 0, "ipsweep"))
    elif kind == "syn_flood":
        dst = topo.nodes[attack["dst"]]
        for _ in range(np.random.poisson(rate)):
            conns.append(mk(dst, "tcp", 80, "neptune"))
    elif kind == "icmp_flood":
        dst = topo.nodes[attack["dst"]]
        for _ in range(np.random.poisson(rate)):
            conns.append(mk(dst, "icmp", 0, "smurf"))
    elif kind == "brute_force":
        dst = topo.nodes[attack["dst"]]
        for _ in range(np.random.poisson(rate)):
            conns.append(mk(dst, "tcp", 23, "guess_passwd"))
    return conns
