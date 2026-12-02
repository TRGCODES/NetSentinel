"""
app.py - Starts NetSentinel: the simulator + AI in the background and the
dashboard at http://localhost:5000

Run:  python app.py      (or double-click START_NETSENTINEL.bat)
"""
import json
import sys
import threading
import webbrowser
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "simulator"))
sys.path.insert(0, str(ROOT / "ai"))

from engine import Simulation   # noqa: E402
import netops                    # noqa: E402
import report                    # noqa: E402
import traffic                   # noqa: E402
from lab import Lab              # noqa: E402

print("Loading the AI model and the network simulator (about 10 seconds)...")
sim = Simulation()
# A second, identical network with NO AI. It receives exactly the same attacks,
# so the dashboard can show side by side what the AI prevents.
twin = Simulation(load_ai=False)
twin.mode = "off"
sim.on_step = twin.step
lab = Lab(sim)                   # hands-on lab: ping, DHCP, DNS, web ... packet by packet
app = Flask(__name__, static_folder=str(ROOT / "web"), static_url_path="/web")
app.json.sort_keys = False          # keep the attack list in a logical order


@app.route("/")
def index():
    return send_from_directory(ROOT / "web", "index.html")


@app.route("/api/topology")
def topology():
    with sim.lock:
        data = sim.topo.to_dict()
    data["attacks"] = {k: {kk: v[kk] for kk in ("name", "family", "what", "default_src", "default_dst")}
                       for k, v in traffic.ATTACKS.items()}
    data["nat"] = netops.STATIC_NAT
    return jsonify(data)


@app.route("/api/state")
def state():
    snap = sim.snapshot()
    with sim.lock:
        snap["lab"] = lab.state()
    with twin.lock:
        snap["twin"] = {"summary": twin.summary(), "status": twin.node_status(),
                        "health": [x["health"] for x in twin.series]}
    return jsonify(snap)


@app.route("/api/model")
def model_report():
    path = ROOT / "results" / "metrics.json"
    exp = ROOT / "results" / "experiments.json"
    return jsonify({"metrics": json.loads(path.read_text()) if path.exists() else None,
                    "experiments": json.loads(exp.read_text()) if exp.exists() else None})


@app.route("/results/<path:name>")
def results_file(name):
    return send_from_directory(ROOT / "results", name)


@app.route("/api/control", methods=["POST"])
def control():
    body = request.get_json(force=True)
    action = body.get("action")
    if action == "start":
        sim.start()
    elif action == "pause":
        sim.pause()
    elif action == "reset":
        sim.reset()
        twin.reset()
        with sim.lock:
            lab.reset()
    elif action == "speed":
        sim.speed = float(body.get("value", 1))
    elif action == "mode":
        sim.set_mode(body.get("value", "ips"))
    elif action == "attack":
        if not sim.running:
            sim.start()
        aid = sim.launch(body["kind"], body.get("src") or None, body.get("dst") or None)
        twin.launch(body["kind"], body.get("src") or None, body.get("dst") or None)
        assert aid  # ids stay in step because both networks get the same launches
    elif action == "stop_attack":
        sim.stop_attack(body.get("id"))
        twin.stop_attack(body.get("id"))
    elif action == "block":
        sim.block(body["ip"], "Blocked by administrator after AI alert")
    elif action == "release":
        sim.release(body["ip"])
    # ---- network operations: applied to BOTH networks so the comparison stays fair
    elif action == "cut":
        ok = sim.cut(body["a"], body["b"], bool(body.get("cut", True)))
        twin.cut(body["a"], body["b"], bool(body.get("cut", True)))
        return jsonify({"ok": ok})
    elif action == "cable":
        ok = sim.set_cable(body["a"], body["b"], body.get("cable", "straight"))
        twin.set_cable(body["a"], body["b"], body.get("cable", "straight"))
        return jsonify({"ok": ok, "reason": sim.topo.down_reason(body["a"], body["b"]) if ok and not sim.topo.usable(body["a"], body["b"]) else ""})
    elif action == "move":
        evs = sim.move(body["id"], body["x"], body["y"])
        twin.move(body["id"], body["x"], body["y"])
        return jsonify({"ok": True, "events": evs, "wifi": sim.topo.wifi_info()})
    elif action == "hacker_ip":
        ok, info = sim.change_ip(body.get("id", "hacker"), body.get("ip", ""))
        if ok:
            twin.change_ip(body.get("id", "hacker"), body.get("ip", ""))
            return jsonify({"ok": True, "old": info, "new": sim.topo.nodes[body.get("id", "hacker")].ip})
        return jsonify({"ok": False, "error": info})
    elif action == "acl":
        res = sim.manual_rule(body.get("line", ""))
        if "error" not in res:
            twin.manual_rule(body.get("line", ""))
        return jsonify({k: (v.cisco() if hasattr(v, "cisco") else v) for k, v in res.items()})
    return jsonify({"ok": True})


# ------------------------------------------------------------------ hands-on lab
@app.route("/api/lab/exec", methods=["POST"])
def lab_exec():
    body = request.get_json(force=True)
    with sim.lock:
        if body.get("dev") not in sim.topo.nodes:
            return jsonify({"error": "unknown device"}), 404
        return jsonify(lab.exec(body["dev"], body.get("cmd", "")))


@app.route("/api/lab/browse", methods=["POST"])
def lab_browse():
    body = request.get_json(force=True)
    with sim.lock:
        lab.sync()
        return jsonify(lab.browse(body["dev"], body.get("url", "portal.campus.edu")))


@app.route("/api/lab/config", methods=["POST"])
def lab_config():
    b = request.get_json(force=True)
    with sim.lock:
        if b.get("mode") == "dhcp":
            return jsonify(lab.set_dhcp(b["dev"]))
        return jsonify(lab.set_static(b["dev"], b.get("ip", "").strip(), b.get("mask", "").strip(),
                                      b.get("gw", "").strip(), b.get("dns", "").strip()))


@app.route("/api/lab/plug", methods=["POST"])
def lab_plug():
    b = request.get_json(force=True)
    with sim.lock:
        return jsonify(lab.plug(b["dev"], bool(b.get("plugged", True))))


@app.route("/api/lab/poweron", methods=["POST"])
def lab_poweron():
    with sim.lock:
        return jsonify(lab.power_on())


@app.route("/api/lab/device/<dev>")
def lab_device(dev):
    with sim.lock:
        if dev not in sim.topo.nodes:
            return jsonify({"error": "unknown device"}), 404
        return jsonify(lab.device_info(dev))


# ------------------------------------------------------------------ network tools
@app.route("/api/packets")
def recent_packets():
    """The last connections, for the packet inspector's picker."""
    kind = request.args.get("kind", "all")
    with sim.lock:
        rows = list(sim.recent)[-400:]
        if kind == "attack":
            rows = [c for c in rows if c["label"] != "normal"]
        elif kind == "normal":
            rows = [c for c in rows if c["label"] == "normal"]
        n = sim.topo.nodes
        out = [{"id": c["id"], "t": round(c["time"], 2), "src": n[c["src"]].label, "dst": n[c["dst"]].label,
                "proto": c["protocol_type"], "service": c["service"], "dport": c["dport"],
                "outcome": c.get("outcome"), "truth": c["label"]} for c in rows[-30:][::-1]]
    return jsonify(out)


@app.route("/api/packet/<int:cid>")
def packet(cid):
    with sim.lock:
        c = next((c for c in reversed(sim.recent) if c["id"] == cid), None)
        if c is None:
            return jsonify({"error": "That packet is too old - pick a newer one"}), 404
        return jsonify(netops.inspect(sim.topo, c))


@app.route("/api/ping", methods=["POST"])
def ping():
    body = request.get_json(force=True)
    with sim.lock:
        fn = netops.traceroute if body.get("mode") == "tracert" else netops.ping
        return jsonify(fn(sim, body["src"], body["dst"].strip()))


@app.route("/api/device/<dev>")
def device(dev):
    with sim.lock:
        if dev not in sim.topo.nodes:
            return jsonify({"error": "unknown device"}), 404
        cmds = netops.device_commands(sim.topo, dev)
        cmd = request.args.get("cmd") or cmds[0]
        return jsonify({"device": sim.topo.nodes[dev].label, "commands": [[c, netops.COMMANDS[c][0]] for c in cmds],
                        "cmd": cmd, "output": netops.run_command(sim, dev, cmd)})


@app.route("/api/vlantest")
def vlantest():
    with sim.lock:
        return jsonify(netops.vlan_test(sim))


@app.route("/api/pcap")
def pcap():
    seconds = int(request.args.get("seconds", 30))
    with sim.lock:
        data, n_pk, n_conn = netops.build_pcap(sim, seconds)
    name = f"netsentinel_t{int(sim.t)}s_last{seconds}s.pcap"
    return Response(data, mimetype="application/vnd.tcpdump.pcap",
                    headers={"Content-Disposition": f"attachment; filename={name}",
                             "X-Packets": str(n_pk), "X-Connections": str(n_conn)})


@app.route("/report/<int:iid>")
def incident_report(iid):
    with sim.lock, twin.lock:
        html = report.incident_html(sim, twin, iid)
    if html is None:
        return "No such incident", 404
    return Response(html, mimetype="text/html")


def open_browser():
    webbrowser.open("http://localhost:5000")


if __name__ == "__main__":
    sim.start()
    threading.Timer(1.5, open_browser).start()
    print("NetSentinel is running ->  http://localhost:5000   (close this window to stop)")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
