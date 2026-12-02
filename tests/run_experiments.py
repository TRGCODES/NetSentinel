"""
run_experiments.py - Does the AI actually protect the network?

For every attack we run the SAME simulation (same random seed) three times:
    AI OFF  |  AI in IDS mode (alerts only)  |  AI in IPS mode (automatic blocking)
and measure what the attacker achieved and what legitimate users experienced.

Results: results/experiments.json, results/experiment_service.png,
         results/experiment_attack_reach.png
Run:  python tests/run_experiments.py      (about 1 minute)
"""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "simulator"))
from engine import Simulation  # noqa: E402

ATTACK_SECONDS, WARMUP = 40, 10
RESULTS = ROOT / "results"
NAMES = {"port_scan": "Port Scan", "ping_sweep": "Ping Sweep", "syn_flood": "SYN Flood",
         "icmp_flood": "ICMP Flood", "brute_force": "Brute-Force"}


def run(kind, mode, seed=42):
    sim = Simulation(seed=seed)
    sim.set_mode(mode)
    for _ in range(WARMUP):
        sim.step()
    ok0, fail0 = sim.totals["legit_web_ok"], sim.totals["legit_web_fail"]
    aid = sim.launch(kind)
    health = []
    for _ in range(ATTACK_SECONDS):
        sim.step()
        health.append(sim.series[-1]["health"])
    inc = next(i for i in sim.incidents if i["id"] == aid)
    ok = sim.totals["legit_web_ok"] - ok0
    fail = sim.totals["legit_web_fail"] - fail0
    k = sim.kpis()
    return {
        "attack": NAMES[kind], "mode": mode,
        "attack_connections": inc["attempts"],
        "reached_target": inc["reached"],
        "reach_pct": round(100 * inc["reached"] / max(inc["attempts"], 1), 1),
        "discovered": len(inc["discovered"]),
        "password_cracked": bool(inc.get("cracked")),
        "detect_after_s": None if inc["first_detect"] is None else inc["first_detect"] - inc["start"],
        "blocked_after_s": None if inc["blocked"] is None else inc["blocked"] - inc["start"],
        "legit_web_success_pct": round(100 * ok / max(ok + fail, 1), 1),
        "min_health": min(health),
        "innocent_hosts_blocked": len([ip for ip in sim.fw.quarantined() if ip != inc["src_ip"]]),
        "ai_precision": k["precision"], "ai_recall": k["recall"], "ai_fpr": k["fpr"],
        "health_series": health,
    }


def main():
    rows = [run(kind, mode) for kind in NAMES for mode in ("off", "ids", "ips")]
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "experiments.json").write_text(json.dumps(rows, indent=2))

    print(f"{'attack':<12}{'mode':<5}{'reach%':>8}{'found':>7}{'cracked':>9}{'detect':>8}{'block':>7}"
          f"{'web ok%':>9}{'innocent':>10}")
    for r in rows:
        print(f"{r['attack']:<12}{r['mode']:<5}{r['reach_pct']:>8}{r['discovered']:>7}"
              f"{str(r['password_cracked']):>9}{str(r['detect_after_s']):>8}{str(r['blocked_after_s']):>7}"
              f"{r['legit_web_success_pct']:>9}{r['innocent_hosts_blocked']:>10}")

    # chart 1: web service availability during the two floods
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, name in zip(axes, ("SYN Flood", "ICMP Flood")):
        for mode, colour, label, style, lw in (("off", "#dc2626", "AI off", "-", 3),
                                               ("ids", "#f59e0b", "AI alerts only (IDS) - same as off", "--", 1.6),
                                               ("ips", "#2563eb", "AI auto-block (IPS)", "-", 2.5)):
            r = next(x for x in rows if x["attack"] == name and x["mode"] == mode)
            smooth = np.convolve(r["health_series"], np.ones(3) / 3, mode="valid")   # 3-second average
            ax.plot(range(3, ATTACK_SECONDS + 1), smooth, color=colour, lw=lw, ls=style, label=label)
        ax.set_title(f"{name} on the Web-Server", loc="left", fontsize=12, fontweight="bold", color="#1f2937")
        ax.set_xlabel("Seconds since the attack started", color="#6b7280")
        ax.set_ylim(-5, 105)
        ax.grid(True, color="#e5e7eb")
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    axes[0].set_ylabel("Real users served (%, 3 s average)", color="#6b7280")
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, loc="lower center", ncol=3, frameon=False, fontsize=10)
    fig.tight_layout(rect=[0, 0.08, 1, 1])
    fig.savefig(RESULTS / "experiment_service.png", dpi=150)
    plt.close(fig)

    # chart 2: share of attack traffic that reached its target
    names = list(NAMES.values())
    x = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(9, 4.2))
    for off, mode, colour, label in ((-0.27, "off", "#dc2626", "AI off"), (0, "ids", "#f59e0b", "IDS"),
                                     (0.27, "ips", "#2563eb", "IPS")):
        vals = [next(r for r in rows if r["attack"] == n and r["mode"] == mode)["reach_pct"] for n in names]
        bars = ax.bar(x + off, vals, 0.26, color=colour, label=label)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.0f}", ha="center", fontsize=8, color="#1f2937")
    ax.set_xticks(x, names)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Attack traffic that reached the target (%)", color="#6b7280")
    ax.set_title("How much of each attack got through (40 s attack)", loc="left", fontsize=12,
                 fontweight="bold", color="#1f2937")
    ax.legend(frameon=False, fontsize=9)
    ax.yaxis.grid(True, color="#e5e7eb")
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(RESULTS / "experiment_attack_reach.png", dpi=150)
    plt.close(fig)
    print("\nSaved -> results/experiments.json, experiment_service.png, experiment_attack_reach.png")


if __name__ == "__main__":
    main()
