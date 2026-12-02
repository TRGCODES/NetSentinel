"""
features.py - Turns simulated connections into the 41 NSL-KDD features.

The AI model was trained on NSL-KDD, so it expects every connection to be
described by the same 41 numbers. Those features come in three groups:

1. BASIC features of one connection: protocol, service, flag, duration,
   bytes sent/received.  -> decided by the traffic generator + the network.

2. CONTENT features: failed logins, root shell, files created ...
   -> taken from real NSL-KDD connections of the same kind (traffic.py).

3. TRAFFIC features: computed HERE, live, from the history of the network:
     * "time-based"  : look at all connections in the last 2 seconds
     * "host-based"  : look at the last 255 connections
   e.g. count       = how many connections went to the same host in the last 2 s
        serror_rate = % of those connections that got no answer (SYN errors)
   A SYN flood or a port scan changes these numbers dramatically - which is
   exactly what the Random Forest learned to notice.
"""
from collections import deque

SYN_ERROR_FLAGS = {"S0", "S1", "S2", "S3"}
REJ_FLAGS = {"REJ"}

TIME_WINDOW = 2.0      # seconds (as in KDD'99)
HOST_WINDOW = 255      # connections (KDD values are capped at 255)


def _rate(n, d):
    return round(n / d, 2) if d else 0.0


class FeatureExtractor:
    def __init__(self):
        self.recent = deque()                    # connections in the last 2 s
        self.history = deque(maxlen=HOST_WINDOW)  # last 255 connections

    def reset(self):
        self.recent.clear()
        self.history.clear()

    def add(self, rec):
        """Fill rec (dict) with the 23 traffic features, then remember it."""
        t, dst, srv = rec["time"], rec["dst_ip"], rec["service"]
        while self.recent and t - self.recent[0]["time"] > TIME_WINDOW:
            self.recent.popleft()

        # ---------- time-based (last 2 seconds) ----------
        same_host = [r for r in self.recent if r["dst_ip"] == dst]
        same_srv = [r for r in self.recent if r["service"] == srv]
        count, srv_count = len(same_host) + 1, len(same_srv) + 1   # +1 = this connection
        serr = rec["flag"] in SYN_ERROR_FLAGS
        rerr = rec["flag"] in REJ_FLAGS
        rec["count"] = min(count, 511)
        rec["srv_count"] = min(srv_count, 511)
        rec["serror_rate"] = _rate(sum(r["flag"] in SYN_ERROR_FLAGS for r in same_host) + serr, count)
        rec["srv_serror_rate"] = _rate(sum(r["flag"] in SYN_ERROR_FLAGS for r in same_srv) + serr, srv_count)
        rec["rerror_rate"] = _rate(sum(r["flag"] in REJ_FLAGS for r in same_host) + rerr, count)
        rec["srv_rerror_rate"] = _rate(sum(r["flag"] in REJ_FLAGS for r in same_srv) + rerr, srv_count)
        rec["same_srv_rate"] = _rate(sum(r["service"] == srv for r in same_host) + 1, count)
        rec["diff_srv_rate"] = _rate(sum(r["service"] != srv for r in same_host), count)
        rec["srv_diff_host_rate"] = _rate(sum(r["dst_ip"] != dst for r in same_srv), srv_count)

        # ---------- host-based (last 255 connections) ----------
        h_host = [r for r in self.history if r["dst_ip"] == dst]
        h_srv = [r for r in self.history if r["service"] == srv]
        h_host_srv = [r for r in h_host if r["service"] == srv]
        n_host, n_srv, n_hs = len(h_host) + 1, len(h_srv) + 1, len(h_host_srv) + 1
        rec["dst_host_count"] = min(n_host, 255)
        rec["dst_host_srv_count"] = min(n_hs, 255)
        rec["dst_host_same_srv_rate"] = _rate(n_hs, n_host)
        rec["dst_host_diff_srv_rate"] = _rate(n_host - n_hs, n_host)
        rec["dst_host_same_src_port_rate"] = _rate(
            sum(r["sport"] == rec["sport"] for r in h_host) + 1, n_host)
        rec["dst_host_srv_diff_host_rate"] = _rate(sum(r["dst_ip"] != dst for r in h_srv), n_srv)
        rec["dst_host_serror_rate"] = _rate(sum(r["flag"] in SYN_ERROR_FLAGS for r in h_host) + serr, n_host)
        rec["dst_host_srv_serror_rate"] = _rate(
            sum(r["flag"] in SYN_ERROR_FLAGS for r in h_host_srv) + serr, n_hs)
        rec["dst_host_rerror_rate"] = _rate(sum(r["flag"] in REJ_FLAGS for r in h_host) + rerr, n_host)
        rec["dst_host_srv_rerror_rate"] = _rate(
            sum(r["flag"] in REJ_FLAGS for r in h_host_srv) + rerr, n_hs)

        self.recent.append(rec)
        self.history.append(rec)
        return rec
