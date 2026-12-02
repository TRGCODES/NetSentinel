import sys, time
sys.path.insert(0, "simulator")
from engine import Simulation
sim = Simulation(seed=1)
def run(n):
    for _ in range(n):
        t0=time.time(); sim.step(); dt=time.time()-t0
    return dt
dt=run(15); k=sim.kpis(); print("normal only: dt=%.3f acc=%s fpr=%s conf=%s alerts=%d q=%d" % (dt,k['accuracy'],k['fpr'],k['confusion'],len(sim.alerts),k['quarantined']))
for kind in ["port_scan","ping_sweep","syn_flood","icmp_flood","brute_force"]:
    sim.reset(); run(8)
    aid=sim.launch(kind); dt=run(20)
    inc=[i for i in sim.incidents if i['id']==aid][0]; k=sim.kpis()
    print(f"{kind:12s} dt={dt:.3f} detect={inc['first_detect']} blocked={inc['blocked']} start={inc['start']} attempts={inc['attempts']} reached={inc['reached']} prec={k['precision']} rec={k['recall']} fpr={k['fpr']} q={sim.fw.quarantined()} health={k['web_health']} cracked={sim.cracked} legitfail={inc['legit_failures']}")
    print("   alerts:", [(a['t'],a['src'],a['family'],a['count'],a['conf'],a['action']) for a in list(sim.alerts)[:4]])
