"""
report.py - Printable incident report (one per attack).

The dashboard opens /report/<id> in a new tab. The page is plain HTML styled for
A4 paper; the browser's "Save as PDF" turns it into a PDF file, so no extra
Python library is needed.
"""
from datetime import datetime
from html import escape

ADVICE = {
    "port_scan": ["Keep the AI rule until the host has been checked for malware.",
                  "Close or filter services that do not need to be reachable from the guest VLAN.",
                  "Enable port-security / 802.1X on guest access so unknown devices are identified."],
    "ping_sweep": ["Keep the AI rule until the host has been checked.",
                   "Consider rate-limiting ICMP from the guest VLAN on R1 (ip icmp rate-limit unreachable).",
                   "Review which hosts answered: every discovered host is a possible next target."],
    "syn_flood": ["Enable TCP SYN cookies on the web server so the half-open queue cannot be exhausted.",
                  "Ask the ISP for upstream filtering if the attack returns from many addresses (DDoS).",
                  "Add TCP intercept / connection limits on FW-EDGE for the web server's public address."],
    "icmp_flood": ["Ask the ISP to filter or rate-limit ICMP towards 203.0.113.0/24: the WAN uplink still fills "
                   "up before our firewall can drop the packets.",
                   "Keep ICMP permitted only to the web server for monitoring (rule 15) and rate-limit it.",
                   "Monitor the WAN link utilisation (shown on the map) during attacks."],
    "brute_force": ["Treat the source PC as compromised: isolate it and scan it for malware.",
                    "Replace Telnet (port 23, clear text) with SSH and enforce strong passwords.",
                    "Enable account lock-out after 5 failed logins on the File-Server."],
}


def _fmt(v, unit=" s"):
    return "&ndash;" if v is None else f"{v:.0f}{unit}"


def _chart(sim, twin, start, end):
    pts = [s for s in sim.long if start - 5 <= s["t"] <= end + 2]
    tw = {s["t"]: s for s in twin.long if start - 5 <= s["t"] <= end + 2}
    if len(pts) < 2:
        return "<p class='muted'>Not enough data for a chart yet.</p>"
    t0, t1 = pts[0]["t"], pts[-1]["t"]
    W, H, L, B = 660, 190, 40, 24

    def xy(t, v):
        return L + (W - L - 10) * (t - t0) / max(1, t1 - t0), 10 + (H - B - 10) * (1 - v / 100)

    def smooth(vals, k=4):
        return [sum(vals[max(0, i - k + 1):i + 1]) / len(vals[max(0, i - k + 1):i + 1]) for i in range(len(vals))]
    a = smooth([p["health"] for p in pts])
    b = smooth([tw[p["t"]]["health"] if p["t"] in tw else 100 for p in pts])
    line = lambda vals: " ".join("%.1f,%.1f" % xy(p["t"], v) for p, v in zip(pts, vals))
    grid = "".join(f"<line x1='{L}' x2='{W - 10}' y1='{xy(t0, g)[1]:.1f}' y2='{xy(t0, g)[1]:.1f}' stroke='#ddd'/>"
                   f"<text x='4' y='{xy(t0, g)[1] + 4:.1f}' font-size='10' fill='#666'>{g}%</text>" for g in (0, 50, 100))
    sx = xy(start, 0)[0]
    return f"""<svg viewBox='0 0 {W} {H}' width='100%'>{grid}
      <line x1='{sx:.1f}' x2='{sx:.1f}' y1='10' y2='{H - B}' stroke='#c00' stroke-dasharray='4 3'/>
      <text x='{sx + 4:.1f}' y='20' font-size='10' fill='#c00'>attack starts</text>
      <polyline points='{line(a)}' fill='none' stroke='#15803d' stroke-width='2.2'/>
      <polyline points='{line(b)}' fill='none' stroke='#dc2626' stroke-width='2' stroke-dasharray='5 4'/>
      <text x='{L}' y='{H - 6}' font-size='10' fill='#666'>t = {t0:.0f} s</text>
      <text x='{W - 60}' y='{H - 6}' font-size='10' fill='#666'>t = {t1:.0f} s</text>
      <rect x='{W - 220}' y='{H - B - 34}' width='10' height='3' fill='#15803d'/><text x='{W - 205}' y='{H - B - 30}' font-size='10'>with AI</text>
      <rect x='{W - 150}' y='{H - B - 34}' width='10' height='3' fill='#dc2626'/><text x='{W - 135}' y='{H - B - 30}' font-size='10'>without AI</text>
    </svg>"""


def incident_html(sim, twin, iid):
    inc = next((i for i in sim.incidents if i["id"] == iid), None)
    if inc is None:
        return None
    tinc = next((i for i in twin.incidents if i["id"] == iid), None)
    now = sim.t
    end = inc["stopped"] if inc["stopped"] is not None else now
    ips = {inc["src_ip"]} | {c["old"] for c in inc.get("ip_changes", [])}
    fw_entries = [e for e in sim.fw_log if e.get("ip") in ips and inc["start"] <= e["t"] <= end + 1][::-1]
    alerts = [a for a in sim.alerts if a["ip"] in ips and inc["start"] <= a["t"] <= end + 1][::-1][:12]
    reach = 100 * inc["reached"] / inc["attempts"] if inc["attempts"] else 0
    treach = 100 * tinc["reached"] / tinc["attempts"] if tinc and tinc["attempts"] else 0
    if inc["blocked"] is not None:
        verdict, vcls = "CONTAINED by the AI firewall rule", "ok"
    elif inc["first_detect"] is not None:
        verdict, vcls = "DETECTED - waiting for the administrator to approve the rule" if sim.mode == "ids" \
            else "DETECTED, not yet blocked", "warn"
    elif inc["attempts"] and inc["reached"] == 0:
        verdict, vcls = "STOPPED by the existing firewall rules - nothing reached the target, so no AI rule was needed", "ok"
    elif sim.mode == "off":
        verdict, vcls = "NOT DETECTED - AI defence was switched OFF", "bad"
    else:
        verdict, vcls = "NOT DETECTED", "bad"
    if inc["stopped"] is not None:
        verdict += f" &middot; attack stopped at t = {inc['stopped']:.0f} s"

    timeline = [(inc["start"], f"Attack started: {escape(inc['src_label'])} ({inc['src_ip'] if not inc.get('ip_changes') else inc['ip_changes'][0]['old']}) "
                               f"&rarr; {escape(inc['dst_label'])}")]
    if inc["first_detect"] is not None:
        timeline.append((inc["first_detect"], "AI raised the first alert"))
    if inc["blocked"] is not None:
        timeline.append((inc["blocked"], "AI firewall rule applied - attack traffic dropped at the network edge"))
    for ch in inc.get("ip_changes", []):
        timeline.append((ch["t"], f"Attacker changed IP {ch['old']} &rarr; {ch['new']}: the old rule no longer matches"))
        if ch.get("detected") is not None:
            timeline.append((ch["detected"], f"AI recognised the same behaviour from {ch['new']}"))
        if ch.get("caught") is not None:
            timeline.append((ch["caught"], f"New rule for {ch['new']} applied ({'within 1 s' if ch['caught'] - ch['t'] < 1 else f"{ch['caught'] - ch['t']:.0f} s"} after the change)"))
    if inc.get("cracked") is not None:
        timeline.append((inc["cracked"], "<b>Weak password on File-Server was guessed</b>"))
    if inc["stopped"] is not None:
        timeline.append((inc["stopped"], "Attack stopped"))
    timeline.sort(key=lambda x: x[0])

    rules_html = "".join(f"""<div class='rule'><b>{escape(e['threat'])}</b> &middot; {e['by']} at t = {e['t']:.0f} s
        {f"&middot; {e['conf'] * 100:.1f}% confidence" if e.get('conf') else ""}<br>
        <span class='muted'>{escape(e['why'])}</span>
        <pre>{escape(chr(10).join(e['commands']))}</pre></div>""" for e in fw_entries) or \
        "<p class='muted'>No firewall rule was written for this attack.</p>"
    alerts_html = "".join(f"<tr><td>{a['t']:.0f} s</td><td>{escape(a['src'])} {a['ip']}</td><td>{a['family']}</td>"
                          f"<td>{a['count']}</td><td>{a['conf'] * 100:.1f}%</td><td>{a['action'].upper()}</td></tr>" for a in alerts)
    damage = []
    if inc["discovered"]:
        damage.append(f"{len(inc['discovered'])} host(s)/open port(s) discovered by the attacker")
    if inc.get("cracked") is not None:
        damage.append("File-Server password cracked")
    if inc["legit_failures"]:
        damage.append(f"{inc['legit_failures']} real web users could not be served")
    tdamage = []
    if tinc:
        if tinc["discovered"]:
            tdamage.append(f"{len(tinc['discovered'])} host(s)/open port(s) discovered")
        if tinc.get("cracked") is not None:
            tdamage.append("File-Server password cracked")
        if tinc["legit_failures"]:
            tdamage.append(f"{tinc['legit_failures']} real web users not served")
    advice = "".join(f"<li>{escape(a)}</li>" for a in ADVICE.get(inc["type"], []))

    return f"""<!doctype html><html><head><meta charset='utf-8'>
<title>NetSentinel incident report #{iid}</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  body {{ font: 13.5px/1.5 'Segoe UI', Arial, sans-serif; color: #111; max-width: 820px; margin: 18px auto; padding: 0 16px; }}
  h1 {{ font-size: 22px; margin: 0; }} h2 {{ font-size: 15px; margin: 22px 0 8px; border-bottom: 2px solid #1e3a8a; padding-bottom: 3px; color: #1e3a8a; }}
  .sub {{ color: #555; margin: 2px 0 12px; }}
  .verdict {{ padding: 10px 14px; border-radius: 6px; font-weight: 700; font-size: 15px; margin: 10px 0; }}
  .verdict.ok {{ background: #dcfce7; color: #14532d; }} .verdict.warn {{ background: #fef3c7; color: #78350f; }}
  .verdict.bad {{ background: #fee2e2; color: #7f1d1d; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border: 1px solid #ccc; padding: 5px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  pre {{ background: #0b1220; color: #cbd5e1; padding: 8px 10px; border-radius: 5px; font: 12px/1.45 Consolas, monospace; white-space: pre-wrap; }}
  .rule {{ margin: 8px 0 12px; }} .muted {{ color: #555; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 0 18px; }}
  .bar {{ position: sticky; top: 0; background: #fff; padding: 8px 0; border-bottom: 1px solid #ddd; margin-bottom: 10px; }}
  .bar button {{ font: inherit; padding: 6px 14px; border-radius: 6px; border: 1px solid #1e3a8a; background: #1e3a8a; color: #fff; cursor: pointer; }}
  @media print {{ .bar {{ display: none; }} body {{ margin: 0; }} h2 {{ break-after: avoid; }} .rule, tr {{ break-inside: avoid; }} }}
</style></head><body>
<div class='bar'><button onclick='window.print()'>Print / Save as PDF</button>
  <span class='muted'>&nbsp; In the print dialog choose <b>Save as PDF</b> as the printer.</span></div>
<h1>NetSentinel &mdash; Incident Report #{iid}</h1>
<p class='sub'>{escape(inc['name'])}{'' if inc['family'] in inc['name'] else ' (' + inc['family'] + ')'} &middot; generated {datetime.now().strftime('%d %b %Y, %I:%M %p')}
  &middot; simulation time {now:.0f} s &middot; AI mode at report time: {dict(off='OFF', ids='Alert only', ips='Auto-block')[sim.mode]}</p>
<div class='verdict {vcls}'>{verdict}</div>

<h2>1. Summary</h2>
<table>
  <tr><th style='width:34%'>Attack</th><td>{escape(inc['name'])} &mdash; {escape(inc['what'])}</td></tr>
  <tr><th>Attacker</th><td>{escape(inc['src_label'])}, IP {inc['src_ip']}
     {''.join(f"<br><span class='muted'>earlier IP {c['old']} (changed at t = {c['t']:.0f} s)</span>" for c in inc.get('ip_changes', []))}</td></tr>
  <tr><th>Target</th><td>{escape(inc['dst_label'])}</td></tr>
  <tr><th>Started / detected / blocked</th><td>t = {inc['start']:.0f} s &nbsp;/&nbsp; after {_fmt(None if inc['first_detect'] is None else inc['first_detect'] - inc['start'])}
     &nbsp;/&nbsp; after {_fmt(None if inc['blocked'] is None else inc['blocked'] - inc['start'])}</td></tr>
  <tr><th>Attack connections</th><td>{inc['attempts']:,} sent, {inc['reached']:,} reached the target ({reach:.1f}%),
     {inc['blocked_attempts']:,} dropped by AI rules</td></tr>
  <tr><th>Damage</th><td>{'; '.join(damage) or 'none'}</td></tr>
</table>

<h2>2. With AI vs without AI (same attack, identical twin network)</h2>
<table><tr><th></th><th>With AI</th><th>Without AI</th></tr>
  <tr><td>Attack connections that reached the target</td><td>{reach:.1f}%</td><td>{treach:.1f}%</td></tr>
  <tr><td>Real web users that failed during the attack</td><td>{inc['legit_failures']}</td><td>{tinc['legit_failures'] if tinc else '&ndash;'}</td></tr>
  <tr><td>Damage</td><td>{'; '.join(damage) or 'none'}</td><td>{'; '.join(tdamage) or 'none'}</td></tr>
</table>
<p class='muted' style='margin:10px 0 2px'>Web-Server: share of real users served (5-second average)</p>
{_chart(sim, twin, inc['start'], end)}

<h2>3. Timeline</h2>
<table><tr><th style='width:16%'>Sim time</th><th>Event</th></tr>
{''.join(f"<tr><td>{t:.0f} s</td><td>{txt}</td></tr>" for t, txt in timeline)}</table>

<h2>4. What the AI saw and the rule it wrote</h2>
{rules_html}
{f"<table><tr><th>Time</th><th>Source</th><th>Family</th><th>Suspicious conns (4 s)</th><th>Confidence</th><th>Action</th></tr>{alerts_html}</table>" if alerts_html else ""}

<h2>5. Recommended follow-up</h2>
<ul>{advice}</ul>
<p class='muted' style='margin-top:26px;font-size:11.5px'>NetSentinel &middot; AI-powered self-defending campus network (simulation).
Detection: Random Forest on 41 NSL-KDD features; response: threat-specific deny rule at the top of ACL CAMPUS_EDGE on R1-CORE.</p>
</body></html>"""
