"""netops_check.py - exercises every network tool added in version 3.
Run:  python tests/netops_check.py"""
import sys
sys.path.insert(0, "simulator")
from engine import Simulation
import netops

sim = Simulation(seed=3)
for _ in range(30):
    sim.step()
c = next(c for c in reversed(sim.recent) if c["src"].startswith("staff") and c["dst"] == "inet_srv")
print("== INSPECT staff1 -> Internet:", c["service"], c["outcome"])
for h in netops.inspect(sim.topo, c)["hops"]:
    print(f"  {h['from']:>14} -> {h['to']:<14} {h['l2']['src_mac']} > {h['l2']['dst_mac']} vlan={h['l2']['vlan']} "
          f"{h['l3']['src']}:{h['l4']['sport']} > {h['l3']['dst']}:{h['l4']['dport']} ttl={h['l3']['ttl']}")
c = next(c for c in reversed(sim.recent) if c["src"] == "inet_users" and c["dst"] == "web")
for h in netops.inspect(sim.topo, c)["hops"]:
    print(f"  {h['from']:>14} -> {h['to']:<14} vlan={h['l2']['vlan']} {h['l3']['src']} > {h['l3']['dst']} ttl={h['l3']['ttl']}")
print("\n== PING / TRACERT")
print(netops.ping(sim, "staff1", "web")["text"])
print(netops.traceroute(sim, "staff1", "inet_srv")["text"])
r = netops.ping(sim, "g_laptop", "fin1"); print(r["text"], "\n  ->", r["reason"])
r = netops.traceroute(sim, "hacker", "web"); print(r["text"], "\n  ->", r["reason"])
r = netops.ping(sim, "hacker", "192.168.20.11"); print(r["text"], "\n  ->", r["reason"])
print("\n== TABLES")
for dev, cmd in [("r1", "route"), ("r1", "arp"), ("r1", "dhcp"), ("srv_sw", "mac"), ("fw", "nat"), ("guest_ap", "wifi"), ("staff1", "ipconfig"), ("staff1", "arp")]:
    out = netops.run_command(sim, dev, cmd).splitlines()
    print(f"--- {dev} {cmd} ({len(out)} lines)"); print("\n".join(out[:12]))
print("\n== VLAN TEST")
v = netops.vlan_test(sim)
for row in v["rows"]:
    print(row["from"].ljust(9), " ".join(f"{c['verdict']:>7}" for c in row["cells"]))
print("\n== ACL editor")
for line in ["25 deny tcp 192.168.10.0 0.0.0.255 host 192.168.20.11 eq www", "deny icmp any any", "25 permit ip any any",
             "permit tcp any any range 1000 2000", "30 deny tcp any", "no 99", "no 25", "permit udp any host 8.8.8.8 eq 53 x"]:
    r = sim.manual_rule(line)
    print(f"  {line!r:60} -> {r.get('rule') or r.get('removed') or r.get('error')} {r.get('caret','')}")
print("\n== LINK CUT core_sw <-> srv_sw")
sim.cut("core_sw", "srv_sw", True)
for _ in range(8):
    sim.step()
    st = sim.topo.stp[frozenset(("staff_sw", "srv_sw"))]["state"]
    lost = sum(1 for c in sim.recent if c["time"] >= sim.t - 1 and c["outcome"] == "lost")
    print(f"  t={sim.t:.0f} backup={st:<10} lost this second={lost} health={sim.series[-1]['health']}")
print("  path staff1->web:", sim.topo.path("staff1", "web"))
print("  path inet_users->web:", sim.topo.path("inet_users", "web"))
print(netops.traceroute(sim, "fin1", "web")["text"])
print([e["text"] for e in list(sim.events)[:6]])
sim.cut("core_sw", "srv_sw", False); sim.step()
print("  after repair:", sim.topo.stp[frozenset(("staff_sw", "srv_sw"))]["state"], sim.topo.path("staff1", "web"))
sim.cut("r1", "core_sw", True); sim.step(); sim.step()
print("  r1 trunk cut, status staff1:", sim.node_status()["staff1"]); print(netops.ping(sim, "staff1", "inet_srv")["text"])
print(netops.show_ip_route(sim, "r1"))
sim.cut("r1", "core_sw", False)
print("\n== WIFI")
print(sim.move("g_laptop", 400, 600), sim.topo.wifi_info()["g_laptop"])
print(netops.ping(sim, "g_laptop", "web")["text"])
print(sim.move("g_laptop", 770, 600), sim.topo.wifi_info()["g_laptop"])
print("\n== BANDWIDTH with ICMP flood")
sim.launch("icmp_flood")
for _ in range(6): sim.step()
for l in sim.net_state()["links"]:
    if l["util"] > 0.05: print(f"  {l['a']:>9}-{l['b']:<9} {max(l['ab'], l['ba']):.2f} Mbps / {l['cap']} = {l['util']:.0%}")
print("\n== HACKER IP CHANGE")
print(sim.change_ip("hacker", "45.33.12.7"))
for _ in range(6): sim.step()
inc = sim.incidents[-1]; print("  ip_changes:", inc.get("ip_changes")); print("  quarantined:", sim.fw.quarantined())
print(sim.change_ip("hacker", "192.168.10.5"), sim.change_ip("hacker", "8.8.8.8"), sim.change_ip("hacker", "abc"))
print("\n== PCAP")
data, npk, nconn = netops.build_pcap(sim, 30)
open("/tmp/ns_test.pcap", "wb").write(data)
print(f"  {npk} packets from {nconn} connections, {len(data)} bytes")
