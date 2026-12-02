"""Automated test suite for NetSentinel (run with `pytest`).

Covers the three parts of the project:
  * the network lab  - 32 packet-level checks (ARP, DHCP, routing, ACL, NAT, STP, cabling, OSI L5/L6)
  * the trained model - it loads, and it is the Random Forest described in the README
  * the defence loop  - every attack is detected and blocked within seconds, and no innocent host is blocked
"""
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "simulator"), str(ROOT / "ai")]

from engine import Simulation  # noqa: E402

ATTACKERS = {
    "port_scan": "192.168.30.22",    # Guest-Laptop
    "ping_sweep": "192.168.30.22",   # Guest-Laptop
    "syn_flood": "203.0.113.66",     # Remote-Hacker
    "icmp_flood": "203.0.113.66",    # Remote-Hacker
    "brute_force": "192.168.10.22",  # Staff-PC2
}


def test_network_lab_checks_all_pass():
    """tests/lab_check.py walks every lab experiment packet by packet."""
    out = subprocess.run([sys.executable, "tests/lab_check.py"], cwd=ROOT,
                         capture_output=True, text=True, timeout=900).stdout
    m = re.search(r"(\d+)/(\d+) passed", out)
    assert m, out[-2000:]
    assert m.group(1) == m.group(2), out[-2000:]


def test_trained_model_is_the_documented_random_forest():
    from model import load_bundle
    from config import FEATURE_COLUMNS
    bundle = load_bundle()
    rf = bundle["detector"].named_steps["classifier"]
    assert type(rf).__name__ == "RandomForestClassifier"
    assert rf.n_estimators == 100
    assert len(FEATURE_COLUMNS) == 41


@pytest.fixture(scope="module")
def sim():
    return Simulation(seed=1)


@pytest.mark.parametrize("kind", list(ATTACKERS))
def test_attack_is_blocked_quickly_and_only_the_attacker(sim, kind):
    sim.reset()
    for _ in range(8):
        sim.step()
    aid = sim.launch(kind)
    for _ in range(20):
        sim.step()
    inc = next(i for i in sim.incidents if i["id"] == aid)

    assert inc["first_detect"] is not None, "attack was never detected"
    assert inc["blocked"] is not None, "attacker was never blocked"
    assert inc["blocked"] - inc["start"] <= 3, "block took longer than 3 simulated seconds"
    assert sim.fw.quarantined() == {ATTACKERS[kind]}, "an innocent host was blocked"
    assert not sim.cracked, "the Telnet password was cracked"
    assert sim.kpis()["web_health"] == 100.0, "the campus website did not recover"
