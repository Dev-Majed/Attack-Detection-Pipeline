import json
from collections import defaultdict
from datetime import datetime
import pyshark

# Input PCAP from Wireshark
PCAP_FILE = "captured_traffic.pcapng"

# Output alerts JSON
OUTPUT_ALERTS = "outputs/alerts.json"

# Thresholds (مناسبة لسيناريوك: 3 منافذ + 4 محاولات)
PORTSCAN_THRESHOLD = 3
BRUTEFORCE_THRESHOLD = 3


def now_iso():
    return datetime.now().isoformat()


def analyze_pcap():
    print("🔍 Starting PCAP Analysis (Legendary Plus Edition)...")

    capture = pyshark.FileCapture(PCAP_FILE, keep_packets=False)

    # Track ports contacted per source IP (any TCP packet)
    scanned_ports = defaultdict(set)

    # Track brute force counts per source IP
    brute_force_attempts = defaultdict(int)

    # Track last seen time per alert type (simple timeline hints)
    last_seen_portscan_time = None
    last_seen_bruteforce_time = None

    for pkt in capture:
        try:
            # -------------------------------
            # PORT SCAN (multi-port TCP activity)
            # -------------------------------
            if hasattr(pkt, "tcp") and hasattr(pkt, "ip"):
                src = pkt.ip.src
                dport = int(pkt.tcp.dstport)
                scanned_ports[src].add(dport)

                # keep some timestamp for timeline
                if last_seen_portscan_time is None:
                    last_seen_portscan_time = datetime.fromtimestamp(float(pkt.sniff_timestamp)).isoformat()

            # -------------------------------
            # BRUTE FORCE (HTTP POST /login)
            # -------------------------------
            if hasattr(pkt, "http") and hasattr(pkt, "ip"):
                method = getattr(pkt.http, "request_method", "")
                uri = getattr(pkt.http, "request_uri", "")

                if method == "POST" and "/login" in uri:
                    src = pkt.ip.src
                    brute_force_attempts[src] += 1

                    if last_seen_bruteforce_time is None:
                        last_seen_bruteforce_time = datetime.fromtimestamp(float(pkt.sniff_timestamp)).isoformat()

        except Exception:
            # required: robust error handling
            continue

    capture.close()

    alerts = []

    # -------------------------------
    # Generate PORT SCAN alerts
    # -------------------------------
    for src, ports in scanned_ports.items():
        if len(ports) >= PORTSCAN_THRESHOLD:
            alerts.append({
                "type": "PORT_SCAN",
                "severity": "MEDIUM",
                "risk_score": 6,
                "source": src,
                "time": last_seen_portscan_time or now_iso(),
                "details": {
                    "description": "Multiple TCP destination ports contacted within the capture (reconnaissance behavior).",
                    "ports_scanned_count": len(ports),
                    "ports_scanned": sorted(list(ports))
                },
                "response_action": "REVIEW_FIREWALL_RULES_SIMULATION"
            })

    # -------------------------------
    # Generate BRUTE FORCE alerts
    # -------------------------------
    for src, count in brute_force_attempts.items():
        if count >= BRUTEFORCE_THRESHOLD:
            alerts.append({
                "type": "BRUTE_FORCE",
                "severity": "HIGH",
                "risk_score": 9,
                "source": src,
                "time": last_seen_bruteforce_time or now_iso(),
                "details": {
                    "description": "Repeated HTTP POST requests to /login detected (credential attack pattern).",
                    "attempts": count,
                    "target": "/login"
                },
                "response_action": "BLOCK_IP_SIMULATION"
            })

    # -------------------------------
    # Add a tiny timeline summary object (optional but helpful)
    # -------------------------------
    timeline = []
    if last_seen_portscan_time:
        timeline.append({"phase": "Reconnaissance", "event": "Port scanning detected", "time": last_seen_portscan_time})
    if last_seen_bruteforce_time:
        timeline.append({"phase": "Credential Attack", "event": "Brute force detected", "time": last_seen_bruteforce_time})

    # Save output (alerts + timeline)
    output = {
        "generated_at": now_iso(),
        "pcap_file": PCAP_FILE,
        "alerts": alerts,
        "timeline": timeline
    }

    with open(OUTPUT_ALERTS, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=4, ensure_ascii=False)

    print("\n✅ Analysis complete!")
    print("📌 Alerts saved in outputs/alerts.json")
    print("🚨 Total alerts detected:", len(alerts))


if __name__ == "__main__":
    analyze_pcap()
