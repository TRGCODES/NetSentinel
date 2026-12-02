"""lab_check.py - exercises the hands-on lab: ping, DHCP, DNS, web, tracert, misconfigurations."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "simulator"), str(ROOT / "ai")]
from engine import Simulation  # noqa
from lab import Lab            # noqa

sim = Simulation(load_ai=False)
lab = Lab(sim)


def run(dev, cmd, show=True):
    r = lab.exec(dev, cmd)
    kinds = [s["label"] for s in r["steps"]]
    print(f"\n### {sim.topo.nodes[dev].label}> {cmd}   ok={r['ok']}  steps={len(kinds)}")
    if show:
        print("\n".join(r["lines"]))
    print("   steps:", kinds)
    print("   ->", r["explain"])
    return r


checks = []
def expect(cond, what):
    checks.append((bool(cond), what))

r = run("staff1", "ping 192.168.10.22"); expect(r["ok"] and not any(s["path"] and "r1" in s["path"] for s in r["steps"]), "same-VLAN ping avoids router")
r = run("staff1", "ping 192.168.20.11"); expect(r["ok"] and "ARP Request" in [s["label"] for s in r["steps"]], "inter-VLAN ping with ARP")
r = run("staff1", "ping 192.168.20.11", False); expect(r["ok"] and "ARP Request" not in [s["label"] for s in r["steps"]], "second ping uses ARP cache")
r = run("g_laptop", "ping 192.168.40.21"); expect(not r["ok"] and "line" in r["explain"].lower(), "guest->finance blocked by ACL")
r = run("g_laptop", "ping 192.168.30.21"); expect(not r["ok"], "guest->guest isolation")
r = run("staff1", "ping 8.8.8.8"); expect(r["ok"], "campus -> internet via PAT")
r = run("inet_users", "ping 203.0.113.11"); expect(r["ok"], "internet -> web via static NAT")
r = run("inet_users", "ping 192.168.20.11"); expect(not r["ok"], "private not routed")
r = run("fin1", "nslookup portal.campus.edu"); expect(r["ok"], "DNS works")
r = run("fin1", "ping portal.campus.edu"); expect(r["ok"], "ping by name")
r = run("staff2", "tracert google.com"); expect(r["ok"] and "Trace complete." in r["lines"], "tracert")
r = run("staff3", "ipconfig /release"); expect(r["ok"] and not lab.cfg["staff3"]["ip"], "release")
r = run("staff3", "ping 192.168.10.21"); expect(not r["ok"], "no IP -> general failure")
r = run("staff3", "ipconfig /renew"); expect(r["ok"] and lab.cfg["staff3"]["ip"], "renew DORA")
r = lab.plug("intern"); print("\nplug intern:", r["explain"], [s["label"] for s in r["steps"]], lab.cfg["intern"]["ip"]); expect(r["ok"] and lab.cfg["intern"]["ip"].startswith("192.168.10."), "plug in -> DHCP")
r = lab.set_static("staff2", "192.168.10.21", "255.255.255.0", "192.168.10.1", "192.168.20.10"); print("\nconflict:", r["explain"]); expect(not r["ok"], "IP conflict detected")
r = lab.set_static("staff2", "192.168.10.50", "255.255.255.0", "192.168.10.254", "192.168.20.10"); print("static wrong gw:", r["explain"])
r = run("staff2", "ping 192.168.10.21", False); expect(r["ok"], "wrong gateway: local still works")
r = run("staff2", "ping 192.168.20.11"); expect(not r["ok"], "wrong gateway: remote fails")
r = lab.set_dhcp("staff2"); expect(r["ok"], "back to DHCP")
r = lab.browse("g_phone", "portal.campus.edu"); print("\nbrowse:", r["ok"], r["page"], r.get("stats"), [s["label"] for s in r["steps"]]); expect(r["ok"], "guest browses portal (DNS+TCP+HTTP)")
r = lab.browse("inet_users", "portal.campus.edu"); expect(r["ok"], "internet browses portal via NAT")
r = run("r1", "show ip arp"); r = run("staff_sw", "show mac address-table"); expect(len(lab.mac["staff_sw"]) > 0, "switch learned MACs")
r = run("r1", "show ip dhcp binding"); r = run("r1", "ping 192.168.40.22")
r = run("staff1", "arp -a")
sim.cut("core_sw", "srv_sw")
r = run("staff1", "ping 192.168.20.11", False); print("after cut (STP listening)")
for _ in range(8): sim.step()
r = run("staff1", "ping 192.168.20.11", False); expect(r["ok"], "STP backup restores path")
sim.cut("core_sw", "srv_sw", False)
for _ in range(2): sim.step()
# ---- cable types: unlike devices need straight-through, like devices need crossover
need = {l["a"] + "-" + l["b"]: l["need"] for l in sim.topo.link_list()}
expect(need["staff_sw-staff1"] == "straight" and need["r1-core_sw"] == "straight" and need["core_sw-guest_ap"] == "straight", "straight-through between unlike devices")
expect(need["core_sw-staff_sw"] == "crossover" and need["isp-fw"] == "crossover" and need["fw-r1"] == "crossover" and need["inet_srv-isp"] == "crossover", "crossover between like devices")
sim.set_cable("staff_sw", "staff2", "crossover")
r = run("staff2", "ping 192.168.10.21"); expect(not r["ok"] and "wrong cable" in r["explain"].lower(), "wrong cable (crossover PC-switch): link down")
r = run("staff1", "ping 192.168.10.22", False); expect(not r["ok"], "neighbour unreachable over the wrong cable")
sim.set_cable("staff_sw", "staff2", "straight")
r = run("staff2", "ping 192.168.10.21", False); expect(r["ok"], "straight-through cable fixes it")
sim.set_cable("core_sw", "fin_sw", "straight")
r = run("fin1", "ping 192.168.20.11", False); expect(not r["ok"] and "wrong cable" in r["explain"].lower(), "straight cable between switches: link down")
sim.set_cable("core_sw", "fin_sw", "crossover")
r = run("fin1", "ping 192.168.20.11", False); expect(r["ok"], "crossover between switches restores it")
# ---- OSI layers 5 and 6 in the PDU information
r = lab.browse("g_phone", "portal.campus.edu")
names = {st["label"]: [l["name"].split("  ")[0] for l in st["layers"]] for st in r["steps"]}
expect(names.get("HTTP GET", [])[3:6] == ["Session", "Presentation", "HTTP"] and "Session" in names.get("TCP SYN", []),
       "HTTP and TCP packets show the session (L5) and presentation (L6) layers")
r = run("staff1", "ping 192.168.20.11", False)
expect(not any(l["name"].startswith(("Session", "Presentation")) for st in r["steps"] for l in st["layers"]),
       "ICMP ping has no session or presentation layer")
print("\n==== RESULTS")
for ok, w in checks:
    print(("PASS " if ok else "FAIL ") + w)
print(f"{sum(o for o, _ in checks)}/{len(checks)} passed")
