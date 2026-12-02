<div align="center">

# NetSentinel

### A self-defending campus network

A Packet Tracer-style network simulator with a machine-learning sensor on the core router.<br>
It spots attacks from how traffic behaves, then writes the Cisco ACL rule that stops them.

[![Tests](https://github.com/TRGCODES/NetSentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/TRGCODES/NetSentinel/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Random%20Forest-F7931E?logo=scikitlearn&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

<img src="docs/images/dashboard.png" alt="NetSentinel dashboard: a 24-device campus network with live traffic" width="100%">

</div>

---

## Why

A campus network has to stay open: visitors use the website, guests use Wi-Fi and staff reach the servers.
A firewall access list only checks **addresses and ports**, so a SYN flood to port 80 matches the
same `permit` line as a real visitor and walks straight through.

NetSentinel shows the whole picture in one browser tab. It builds a real campus network you can explore packet by packet,
shows where a static firewall fails, and fixes it with an AI that judges **behaviour** and writes the firewall rule itself.

## Highlights

- **A real campus network, simulated:** 24 devices in 4 VLANs, router-on-a-stick, DHCP, DNS, static NAT and PAT,
  an extended ACL, Spanning Tree failover, and straight-through vs crossover cabling (no auto-MDIX).
- **Packet Tracer-style lab:** 12 guided experiments with every packet animated hop by hop. The packet inspector shows
  Ethernet, 802.1Q, IP, TCP/UDP, the OSI session and presentation layers, and the application layer.
- **Device windows like the real thing:** PCs have IP configuration, a command prompt and a web browser;
  routers and switches have an IOS-style CLI (`show ip route`, `show vlan brief`, `show access-lists`, `show xlate` …).
- **AI on the choke point:** a Random Forest (100 trees, 41 NSL-KDD features) runs on R1-CORE, where every
  inter-VLAN and Internet connection passes.
- **Explainable response:** the AI writes the *narrowest* Cisco ACL rule that stops each attack, in
  **Alert only (IDS)** or **Auto-block (IPS)** mode. Every rule can be released.
- **Measured, not assumed:** a twin network without AI receives exactly the same attacks.

## Screenshots

| Packet-by-packet lab | AI writes the firewall rule |
|---|---|
| <img src="docs/images/lab_packet.png" alt="Lab experiment: Guest-Phone opens the campus website, packet inspector shows each layer"> | <img src="docs/images/attack_blocked.png" alt="Firewall tab: AI rule at line 1 blocks the SYN flood, website health 100%"> |
| *Open the campus website: DNS over UDP, the TCP handshake and HTTP, with every header.* | *Auto-block: a deny rule at line 1 of the R1-CORE ACL. Website health is back to 100 %.* |

<details>
<summary><b>SYN flood with the AI shield off</b></summary>
<br>
<img src="docs/images/attack_ai_off.png" alt="SYN flood with AI off: Web-Server overloaded, website health 30%">
<p><i>The flood fills the web server's half-open queue. Website health falls to 30 % and response time to 935 ms.</i></p>
</details>

## Quick start

Requires **Python 3.10+**.

```bash
git clone https://github.com/TRGCODES/NetSentinel.git
cd NetSentinel
pip install -r requirements.txt
python app.py
```

The dashboard opens at **http://localhost:5000**. On Windows you can double-click `setup.bat` once, then `START_NETSENTINEL.bat`.

**Try this first:** open **Lab** in the side panel and run experiment 1, *Power on the campus*, then experiment 12,
*Stop a SYN flood with the AI*. Click any device on the map to open its window, and any row in the simulation panel to inspect the packet.

## How it works

```mermaid
flowchart TD
    T["<b>Traffic generator</b><br/>~20 normal connections/s + 5 attack types"] --> N["<b>Campus network</b><br/>switching · VLANs · routing · NAT · Spanning Tree"]
    N --> A["<b>ACL CAMPUS_EDGE on R1-CORE</b><br/>first match wins"]
    A --> F["<b>Feature extractor</b><br/>41 NSL-KDD features · 2 s window · last 255 connections"]
    F --> M["<b>Random Forest</b> · 100 trees<br/>attack or normal + confidence"]
    M --> D{"<b>Decision rule</b><br/>per source"}
    D -- "strong evidence" --> R["<b>Narrow Cisco ACL rule</b><br/>inserted at line 1–9"]
    D -- "not enough" --> W["Keep watching"]
    R -. "takes effect next second" .-> A
```

The whole loop runs once every simulated second. The model is trained offline and only loaded at start-up.

### The campus network

| Network | Subnet | Gateway on R1-CORE | Hosts |
|---|---|---|---|
| VLAN 10 · Staff | 192.168.10.0/24 | 192.168.10.1 (G0/1.10) | Staff-PC1, Staff-PC2, Staff-Laptop, Intern-PC (DHCP) |
| VLAN 20 · Servers | 192.168.20.0/24 | 192.168.20.1 (G0/1.20) | DNS .10, Web .11, Mail .12, File .13 (static) |
| VLAN 30 · Guest Wi-Fi | 192.168.30.0/24 | 192.168.30.1 (G0/1.30) | Guest-Phone, Guest-Laptop, Guest-Tablet (DHCP, 2 h lease) |
| VLAN 40 · Finance | 192.168.40.0/24 | 192.168.40.1 (G0/1.40) | Finance-PC1, Finance-PC2 (DHCP) |
| Edge | 10.0.0.0/30, 203.0.113.0/24 | — | FW-EDGE (NAT/PAT), ISP-Router, Internet hosts |

R1-CORE is the DHCP server and the default gateway for every VLAN. One 802.1Q trunk to CORE-SW carries all four
VLANs, so every packet between rooms crosses R1-CORE. That makes it the right place for both the ACL and the AI.

### Networking concepts in the lab

| # | Experiment | Concept |
|---|---|---|
| 1 | Power on the campus | DHCP for every device |
| 2 | Talk to a neighbour | ARP, switching, MAC learning |
| 3 | Use the wrong cable | Straight-through vs crossover |
| 4 | Reach another network | Default gateway, routing, TTL |
| 5 | Plug in the intern's PC | DHCP: Discover, Offer, Request, Ack |
| 6 | Open the campus website | DNS (UDP), TCP handshake, HTTP, OSI layers 5–6 |
| 7 | Trace the route to the Internet | Traceroute, PAT |
| 8 | Guest tries to reach Finance | Extended ACL, first match |
| 9 | Break a computer's settings | Wrong default gateway |
| 10 | A visitor from the Internet | Static NAT |
| 11 | Unplug a core cable | Spanning Tree failover |
| 12 | Stop a SYN flood with the AI | Behaviour-based detection and response |

### From prediction to firewall rule

One wrong prediction must never lock out a real user. A source is blocked only when **all four** conditions
hold over the last 4 seconds:

| Condition | Threshold |
|---|---|
| Flagged connections from the source | ≥ 8 |
| Share of the source's own traffic that is flagged | ≥ 70 % |
| Share of all flagged traffic that comes from it | ≥ 20 % |
| Average model confidence | ≥ 80 % |

A second forest names the attack family, and the family picks the narrowest rule:

| Attack | Rule written on R1-CORE |
|---|---|
| Port scan, ping sweep | `deny ip host <attacker> any` |
| SYN flood | `deny tcp host <attacker> host 192.168.20.11` |
| ICMP flood | `deny icmp host <attacker> any` |
| Telnet brute force | `deny tcp host <attacker> host 192.168.20.13 eq 23` |

## Results

### Detection accuracy

Trained on **305,102** labelled connections: 125,973 from NSL-KDD (KDDTrain+) plus 179,129 recorded from the simulator.
Tested on two sets that were never used for training.

| Metric | Campus test set (88,172 conns) | KDDTest+ benchmark (22,544 conns) |
|---|---:|---:|
| Accuracy | 97.9 % | 78.4 % |
| Precision | 97.0 % | 97.0 % |
| Recall | **99.6 %** | 64.1 % |
| F1-score | **98.3 %** | 77.2 % |
| ROC-AUC | 0.994 | 0.968 |
| False positive rate | 4.4 % | 2.7 % |

- KDDTest+ contains 17 attack types that are not in the training data, which is why recall is lower there.
- Every false positive on the campus set is a real user whose connection *failed during a flood*. No connection
  that was delivered normally was flagged.
- A baseline trained on NSL-KDD alone caught **0 %** of the Telnet brute force on this network; NetSentinel catches **100 %**.
- Random Forest was chosen over Decision Tree, Logistic Regression and Naive Bayes on a 20 % hold-out (F1 98.7%, recall 99.9%).

<p align="center">
  <img src="results/detection_by_attack.png" width="80%" alt="Detection rate per attack: baseline vs NetSentinel">
</p>
<p align="center">
  <img src="results/confusion_matrix.png" width="55%" alt="Confusion matrix on the campus test set">
</p>

### The same attacks, with and without the AI

Each attack ran for 40 seconds on two identical networks (`results/experiments.json`).

| Attack | AI off | AI Auto-block |
|---|---|---|
| SYN flood | 19.3 % of users served | **100 %** of users served |
| ICMP flood | 30.2 % of users served | **100 %** of users served |
| Telnet brute force | Password cracked | Blocked 3 s after detection, password safe |
| Port scan | 2 open services discovered | No probe reaches the target |
| Ping sweep | 9.1 % of probes answered | 0.2 % answered |

**No innocent host was blocked in any of the 15 runs.**

<p align="center">
  <img src="results/experiment_service.png" width="80%" alt="Website users served over time, AI off vs AI on">
</p>

## Project structure

```
NetSentinel/
├── app.py                 Flask server: REST API + dashboard
├── simulator/
│   ├── topology.py        devices, links, VLANs, cabling rule, Spanning Tree
│   ├── traffic.py         normal traffic and the 5 attack generators
│   ├── features.py        the 41 NSL-KDD features per connection
│   ├── firewall.py        extended ACL CAMPUS_EDGE on R1-CORE
│   ├── engine.py          the one-second loop: traffic → ACL → AI → response
│   ├── lab.py             packet-by-packet lab: ARP, DHCP, DNS, TCP/HTTP, NAT, STP
│   ├── netops.py          IOS-style CLI and PC commands
│   └── report.py          incident reports
├── ai/                    dataset builder, training, evaluation, live detector
├── web/                   dashboard (HTML, CSS, JavaScript)
├── models/                trained Random Forest models
├── data/                  NSL-KDD and simulated datasets
├── results/               metrics, experiment results and charts
└── tests/                 pytest suite and lab checks
```

## Retrain and test

```bash
python ai/build_dataset.py     # record labelled traffic from the simulator
python ai/train.py             # train on NSL-KDD + simulator traffic
python ai/evaluate.py          # metrics and charts in results/
python tests/run_experiments.py  # AI-off vs AI-on experiments
python -m pytest               # 32 lab checks, model checks, attack-blocking checks
```

On Windows, `RETRAIN_AI.bat` runs the whole pipeline (about 12 minutes).

## Limitations

- The network runs in a Python simulator, not on real Cisco hardware, and the traffic is generated.
- Recall is lower on attack types the model has never seen (64 % on KDDTest+).
- Blocking one source at a time does not stop an attack from many addresses (DDoS).
- HTTPS (TLS) is not simulated.

## Team

Built as a Computer Networks mini project at RV University, Bengaluru, by
**Rishabh Gotawat** ([@TRGCODES](https://github.com/TRGCODES)), **Samuel Rishon Rajan**, **Rounak Kumar** and **Sai Aarav N Shetty**.

## Acknowledgements

- NSL-KDD dataset: M. Tavallaee, E. Bagheri, W. Lu and A. A. Ghorbani, “A detailed analysis of the KDD CUP 99 data set,”
  *IEEE CISDA*, 2009. Distributed by the [Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/nsl.html).
- L. Breiman, “Random forests,” *Machine Learning*, 45(1), 2001.
- The [Inter](https://rsms.me/inter/) typeface (SIL Open Font License).

## License

Code released under the [MIT License](LICENSE). The NSL-KDD data files in `data/` remain under their original terms.
