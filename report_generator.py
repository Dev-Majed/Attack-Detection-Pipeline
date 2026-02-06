import json
from datetime import datetime

ALERTS_FILE = "outputs/alerts.json"
REPORT_FILE = "outputs/report.html"


def esc(s: str) -> str:
    """Basic HTML escape for safe rendering."""
    s = str(s)
    return (s.replace("&", "&amp;")
             .replace("<", "&lt;")
             .replace(">", "&gt;")
             .replace('"', "&quot;")
             .replace("'", "&#039;"))


def badge_class(severity: str) -> str:
    severity = (severity or "").upper()
    if severity == "HIGH":
        return "badge badge-high"
    if severity == "MEDIUM":
        return "badge badge-med"
    return "badge badge-low"


def risk_badge(score) -> str:
    try:
        s = int(score)
    except Exception:
        s = 0

    if s >= 8:
        cls = "badge badge-high"
    elif s >= 5:
        cls = "badge badge-med"
    else:
        cls = "badge badge-low"
    return f"<span class='{cls}'>{esc(s)}/10</span>"


def fmt_time(t: str) -> str:
    # keep it simple; if empty show "-"
    return esc(t) if t else "-"


def main():
    with open(ALERTS_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    generated_at = data.get("generated_at", "")
    pcap_file = data.get("pcap_file", "captured_traffic.pcapng")
    alerts = data.get("alerts", [])
    timeline = data.get("timeline", [])

    # KPIs
    port_scan_count = sum(1 for a in alerts if a.get("type") == "PORT_SCAN")
    brute_force_count = sum(1 for a in alerts if a.get("type") == "BRUTE_FORCE")
    total_alerts = len(alerts)

    now_str = generated_at or datetime.now().isoformat()

    # Build alerts table rows
    alert_rows = []
    for a in alerts:
        a_type = a.get("type", "UNKNOWN")
        sev = a.get("severity", "LOW")
        score = a.get("risk_score", 0)
        src = a.get("source", "unknown")
        t = a.get("time", "")
        action = a.get("response_action", "—")

        details = a.get("details", {})
        details_summary = "—"

        if a_type == "PORT_SCAN":
            cnt = details.get("ports_scanned_count", "")
            ports = details.get("ports_scanned", [])
            sample = ", ".join(str(p) for p in ports[:10]) if ports else ""
            details_summary = f"Ports scanned: {esc(cnt)}"
            if sample:
                details_summary += f" • Sample: {esc(sample)}{'...' if len(ports) > 10 else ''}"

        elif a_type == "BRUTE_FORCE":
            attempts = details.get("attempts", "")
            target = details.get("target", "/login")
            details_summary = f"Attempts: {esc(attempts)} • Target: {esc(target)}"

        alert_rows.append(f"""
          <tr>
            <td class="mono">{esc(a_type)}</td>
            <td><span class="{badge_class(sev)}">{esc(sev)}</span></td>
            <td>{risk_badge(score)}</td>
            <td class="mono">{esc(src)}</td>
            <td class="mono">{fmt_time(t)}</td>
            <td>{details_summary}</td>
            <td class="mono">{esc(action)}</td>
          </tr>
        """)

    if not alert_rows:
        alert_rows.append("""
          <tr>
            <td colspan="7" class="muted" style="text-align:center; padding:18px;">
              No alerts detected. (Check thresholds or capture content)
            </td>
          </tr>
        """)

    # Build timeline rows
    timeline_rows = []
    for e in timeline:
        phase = e.get("phase", "")
        event = e.get("event", "")
        t = e.get("time", "")
        timeline_rows.append(f"""
          <tr>
            <td class="mono">{fmt_time(t)}</td>
            <td>{esc(phase)}</td>
            <td>{esc(event)}</td>
          </tr>
        """)

    if not timeline_rows:
        timeline_rows.append("""
          <tr>
            <td colspan="3" class="muted" style="text-align:center; padding:18px;">
              No timeline entries available.
            </td>
          </tr>
        """)

    # Simple bars for KPI visuals
    max_count = max(port_scan_count, brute_force_count, 1)
    scan_w = int((port_scan_count / max_count) * 100)
    brute_w = int((brute_force_count / max_count) * 100)

    # Build response actions list
    actions = []
    for a in alerts:
        act = a.get("response_action", "")
        if act:
            actions.append(act)
    actions_unique = sorted(set(actions)) if actions else []

    actions_html = "<li class='muted'>No automated actions.</li>"
    if actions_unique:
        actions_html = "\n".join([f"<li class='mono'>{esc(x)}</li>" for x in actions_unique])

    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Final Security Report</title>
  <style>
    :root {{
      --bg: #0b1220;
      --card: #121b2e;
      --card2: #0f172a;
      --text: #e5e7eb;
      --muted: #9ca3af;
      --line: rgba(255,255,255,.08);
      --accent: #60a5fa;
      --med: #fbbf24;
      --high: #fb7185;
      --low: #34d399;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
      background: radial-gradient(1200px 600px at 20% -10%, rgba(96,165,250,.25), transparent),
                  radial-gradient(1000px 600px at 90% 0%, rgba(251,113,133,.18), transparent),
                  var(--bg);
      color: var(--text);
    }}
    .wrap {{
      max-width: 1150px;
      margin: 0 auto;
      padding: 28px 18px 40px;
    }}
    .top {{
      display:flex;
      gap: 14px;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      margin-bottom: 18px;
    }}
    .title {{
      display:flex;
      flex-direction: column;
      gap: 6px;
    }}
    h1 {{
      font-size: 22px;
      margin: 0;
      letter-spacing: .2px;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 13px;
    }}
    .pill {{
      display:inline-flex;
      gap: 8px;
      align-items:center;
      padding: 8px 12px;
      border: 1px solid var(--line);
      border-radius: 999px;
      background: rgba(18,27,46,.65);
      color: var(--muted);
      font-size: 13px;
    }}
    .grid {{
      display:grid;
      grid-template-columns: repeat(12, 1fr);
      gap: 14px;
      margin: 14px 0 18px;
    }}
    .card {{
      background: linear-gradient(180deg, rgba(18,27,46,.92), rgba(15,23,42,.92));
      border: 1px solid var(--line);
      border-radius: 16px;
      padding: 14px;
      box-shadow: 0 10px 30px rgba(0,0,0,.25);
    }}
    .card h2 {{
      font-size: 14px;
      margin: 0 0 10px;
      color: #cbd5e1;
      letter-spacing: .2px;
    }}
    .kpi {{
      display:flex;
      gap: 10px;
      align-items: baseline;
    }}
    .kpi .num {{
      font-size: 26px;
      font-weight: 800;
    }}
    .kpi .lbl {{
      color: var(--muted);
      font-size: 13px;
    }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New";
      font-size: 12.5px;
    }}
    .muted {{ color: var(--muted); }}

    .bar {{
      margin-top: 10px;
      height: 10px;
      border-radius: 999px;
      background: rgba(255,255,255,.06);
      overflow:hidden;
      border: 1px solid var(--line);
    }}
    .bar > div {{
      height: 100%;
      border-radius: 999px;
    }}
    .bar-scan {{ background: linear-gradient(90deg, var(--accent), rgba(96,165,250,.55)); width: {scan_w}%; }}
    .bar-brute {{ background: linear-gradient(90deg, var(--high), rgba(251,113,133,.55)); width: {brute_w}%; }}

    table {{
      width:100%;
      border-collapse: collapse;
      overflow:hidden;
      border-radius: 14px;
      border: 1px solid var(--line);
    }}
    thead th {{
      text-align:left;
      font-size: 12px;
      color: #cbd5e1;
      background: rgba(255,255,255,.04);
      padding: 10px 10px;
      border-bottom: 1px solid var(--line);
    }}
    tbody td {{
      padding: 10px 10px;
      border-bottom: 1px solid var(--line);
      vertical-align: top;
      color: #e5e7eb;
      font-size: 13px;
    }}
    tbody tr:hover {{
      background: rgba(96,165,250,.06);
    }}

    .badge {{
      display:inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      border: 1px solid var(--line);
      background: rgba(255,255,255,.04);
    }}
    .badge-high {{
      background: rgba(251,113,133,.12);
      border-color: rgba(251,113,133,.25);
      color: #fecdd3;
    }}
    .badge-med {{
      background: rgba(251,191,36,.12);
      border-color: rgba(251,191,36,.25);
      color: #fde68a;
    }}
    .badge-low {{
      background: rgba(52,211,153,.12);
      border-color: rgba(52,211,153,.25);
      color: #bbf7d0;
    }}

    .two {{ grid-column: span 6; }}
    .three {{ grid-column: span 4; }}
    .full {{ grid-column: span 12; }}

    ul, ol {{
      margin: 8px 0 0 18px;
      color: var(--text);
    }}
    li {{ margin: 6px 0; }}

    .footer {{
      margin-top: 16px;
      color: var(--muted);
      font-size: 12px;
    }}

    @media (max-width: 860px) {{
      .three, .two {{ grid-column: span 12; }}
    }}
  </style>
</head>

<body>
  <div class="wrap">
    <div class="top">
      <div class="title">
        <h1>Final Security Report — Legendary Plus</h1>
        <div class="subtitle">Localhost Attack → PCAP Evidence → Detection Rules → Risk Scoring → Response Simulation</div>
      </div>
      <div class="pill">
        <span class="mono">Generated:</span>
        <span class="mono">{esc(now_str)}</span>
      </div>
    </div>

    <div class="grid">
      <div class="card three">
        <h2>Total Alerts</h2>
        <div class="kpi">
          <div class="num">{total_alerts}</div>
          <div class="lbl">detections</div>
        </div>
        <div class="footer mono">Input: {esc(ALERTS_FILE)}</div>
      </div>

      <div class="card three">
        <h2>Port Scan</h2>
        <div class="kpi">
          <div class="num">{port_scan_count}</div>
          <div class="lbl">alert(s)</div>
        </div>
        <div class="bar"><div class="bar-scan"></div></div>
        <div class="footer mono">Reconnaissance indicator</div>
      </div>

      <div class="card three">
        <h2>Brute Force</h2>
        <div class="kpi">
          <div class="num">{brute_force_count}</div>
          <div class="lbl">alert(s)</div>
        </div>
        <div class="bar"><div class="bar-brute"></div></div>
        <div class="footer mono">Credential attack indicator</div>
      </div>

      <div class="card full">
        <h2>Executive Summary</h2>
        <div class="muted">
          This report documents detected suspicious activity during a controlled localhost simulation.
          Evidence was captured in a PCAP file and analyzed using custom Python detection rules.
          Alerts are enriched with severity, risk score, and simulated response actions.
        </div>
      </div>

      <div class="card full">
        <h2>Attack Timeline</h2>
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Phase</th>
              <th>Event</th>
            </tr>
          </thead>
          <tbody>
            {''.join(timeline_rows)}
          </tbody>
        </table>
        <div class="footer mono">Timeline derived from first-seen evidence in PCAP</div>
      </div>

      <div class="card full">
        <h2>Detected Alerts</h2>
        <table>
          <thead>
            <tr>
              <th>Type</th>
              <th>Severity</th>
              <th>Risk</th>
              <th>Source</th>
              <th>Time</th>
              <th>Details</th>
              <th>Response Action</th>
            </tr>
          </thead>
          <tbody>
            {''.join(alert_rows)}
          </tbody>
        </table>
      </div>

      <div class="card two">
        <h2>Automated Response (Simulation)</h2>
        <div class="muted">
          These actions are recommended automatically by the detection engine (simulation only).
        </div>
        <ul>
          {actions_html}
        </ul>
        <div class="footer mono">No real blocking is performed — educational safe mode</div>
      </div>

      <div class="card two">
        <h2>Recommendations</h2>
        <ol>
          <li>Enable <b>rate limiting</b> and <b>account lockout</b> after repeated failed logins.</li>
          <li>Use strong passwords and enable <b>MFA</b> for privileged accounts.</li>
          <li>Close unnecessary ports; restrict services to localhost when possible.</li>
          <li>Deploy IDS/IPS rules to detect multi-port scanning and repeated POST /login patterns.</li>
        </ol>
      </div>

      <div class="card full">
        <h2>Evidence</h2>
        <ul>
          <li><span class="mono">PCAP:</span> {esc(pcap_file)}</li>
          <li><span class="mono">Scan Screenshot:</span> screenshots/scan_capture.png</li>
          <li><span class="mono">Brute Screenshot:</span> screenshots/bruteforce_capture.png</li>
          <li><span class="mono">Conversations Screenshot:</span> screenshots/wireshark_conversations.png</li>
        </ul>
        <div class="footer mono">Tip: keep filenames consistent for submission</div>
      </div>

    </div>

    <div class="footer">
      Generated for educational purposes (safe localhost simulation).<br>
      Project: Full Attack–Detection–Reporting Pipeline (Legendary Plus Edition)
    </div>
  </div>
</body>
</html>
"""

    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"✅ Legendary Plus report generated: {REPORT_FILE}")


if __name__ == "__main__":
    main()
