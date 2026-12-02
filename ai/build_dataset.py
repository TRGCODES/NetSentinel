"""
build_dataset.py - Record labelled traffic from our own simulated network.

Why?  A model trained only on NSL-KDD (traffic recorded in 1998 on a US Air
Force LAN) is unsure about traffic from OUR network - this is called
"domain shift". The standard fix is to add labelled examples from the target
network to the training data ("domain adaptation").

This script runs the simulator many times with the AI switched OFF, launches
every attack with different attackers, targets and intensities, and saves every
connection with its 41 features and its TRUE label.

  * seeds 100-111  -> data/simulated_train.csv.gz  (used for training)
  * seeds 900-905  -> data/simulated_test.csv.gz   (never used for training -
                                                 only for the final evaluation)

Run:  python build_dataset.py
"""
import random
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "simulator"))
sys.path.insert(0, str(ROOT / "ai"))

from config import DATA_DIR, FEATURE_COLUMNS  # noqa: E402
from engine import Simulation               # noqa: E402

# (attack, attacker, target)
SCENARIOS = [
    ("port_scan", "g_laptop", "web"), ("port_scan", "hacker", "web"),
    ("port_scan", "staff2", "files"), ("port_scan", "g_tablet", "mail"),
    ("ping_sweep", "g_laptop", "*"), ("ping_sweep", "staff2", "*"), ("ping_sweep", "hacker", "*"),
    ("syn_flood", "hacker", "web"), ("syn_flood", "g_laptop", "web"),
    ("icmp_flood", "hacker", "web"), ("icmp_flood", "g_phone", "web"),
    ("brute_force", "staff2", "files"), ("brute_force", "staff1", "files"),
    ("brute_force", "g_laptop", "files"), ("brute_force", "fin1", "files"),
]
FLOOD_CAP = 2500
KEEP = ["src", "dst", "label", "family", "outcome"] + FEATURE_COLUMNS


def record_run(seed, scenarios, quiet=20, attack_len=(15, 30), intensity=(0.5, 1.5)):
    rng = random.Random(seed)
    sim = Simulation(seed=seed, load_ai=False)
    sim.mode = "off"
    sim.capture = []
    for _ in range(quiet):                        # normal life only
        sim.step()
    for kind, src, dst in scenarios:
        aid = sim.launch(kind, src, dst, rate_mult=rng.uniform(*intensity))
        for _ in range(rng.randint(*attack_len)):
            sim.step()
        sim.stop_attack(aid)
        for _ in range(rng.randint(5, 12)):      # back to normal for a while
            sim.step()
    # two attacks at the same time
    sim.launch("port_scan", "g_laptop", "web")
    sim.launch("syn_flood", "hacker", "web", rate_mult=rng.uniform(0.6, 1.2))
    for _ in range(15):
        sim.step()
    sim.stop_attack()
    for _ in range(10):
        sim.step()
    rows = [{k: r[k] for k in KEEP} for r in sim.capture]
    df = pd.DataFrame(rows)
    df["seed"] = seed
    # floods produce hundreds of near-identical rows per second: keep a random
    # sample of 2,500 per attack type per run so the dataset stays balanced and small
    parts = [g.sample(n=min(len(g), FLOOD_CAP), random_state=seed)
             if lab in ("neptune", "smurf", "portsweep") else g
             for lab, g in df.groupby("label")]
    return pd.concat(parts).sort_index()


def build(train_seeds=range(100, 112), test_seeds=range(900, 906), verbose=True):
    parts = []
    for s in train_seeds:
        rng = random.Random(s)
        sc = SCENARIOS[:]
        rng.shuffle(sc)
        parts.append(record_run(s, sc))
    train = pd.concat(parts, ignore_index=True)
    # test runs use attack intensities never seen in training: very slow
    # ("stealthy", 20-50 %) and very fast (150-250 %) versions of every attack
    test = pd.concat([record_run(s, SCENARIOS, intensity=(0.2, 0.5) if s % 2 else (1.5, 2.5))
                      for s in test_seeds], ignore_index=True)
    train.to_csv(DATA_DIR / "simulated_train.csv.gz", index=False, compression="gzip")
    test.to_csv(DATA_DIR / "simulated_test.csv.gz", index=False, compression="gzip")
    if verbose:
        for name, d in (("train", train), ("test", test)):
            print(f"simulated_{name}.csv: {len(d):,} connections")
            print(d["label"].value_counts().to_string(), "\n")
    return train, test


if __name__ == "__main__":
    build()
