# 🔥 Project 6 — Full Attack–Detection–Reporting Pipeline 

## 📌 Overview
This project demonstrates a complete **Attack → Detection → Reporting** cybersecurity pipeline in a safe **localhost environment**.

It simulates two common attack techniques:

- **Port Scanning (Reconnaissance Phase)**
- **Brute Force Login Attempts (Credential Attack Phase)**

All traffic is captured using **Wireshark**, analyzed automatically with Python, and exported into a professional SOC-style security report.

---

## 🎯 Project Objectives
✔ Simulate real-world attacks safely on localhost  
✔ Capture evidence in PCAP format  
✔ Detect malicious patterns automatically  
✔ Generate structured alerts with severity + risk scoring  
✔ Produce a professional final HTML dashboard report  

---

## 🛠 Tools & Technologies

| Tool | Purpose |
|------|---------|
| Python 3.10 | Core programming language |
| Flask | Vulnerable login web service |
| Requests | Brute force HTTP login attempts |
| Socket | Port scanning simulation |
| Wireshark | Packet capture + evidence |
| PyShark | PCAP parsing + detection engine |
| HTML/CSS | Final SOC-style report dashboard |

---

## 📂 Project Structure

```
Majed_ALdomini_6/
│
├── app_vulnerable.py
├── brute_force.py
├── port_scanner.py
├── pcap_analyzer.py
├── report_generator.py
│
├── wordlist.txt
├── captured_traffic.pcapng
│
├── outputs/
│   ├── alerts.json
│   └── report.html
│
└── screenshots/
    ├── scan_capture.png
    ├── bruteforce_capture.png
    └── wireshark_conversations.png
```

---

## 🚀 How to Run the Project

### 1) Start the vulnerable Flask service
```bash
python app_vulnerable.py
```

Runs on:
```
http://127.0.0.1:5000
```

---

### 2) Perform Port Scanning Attack
```bash
python port_scanner.py
```

---

### 3) Perform Brute Force Attack
```bash
python brute_force.py
```

---

### 4) Capture Evidence in Wireshark
- Start capture on loopback interface
- Run the attacks above
- Save capture as:

```
captured_traffic.pcapng
```

---

### 5) Analyze PCAP + Generate Alerts
```bash
python pcap_analyzer.py
```

Output:
- `outputs/alerts.json`

---

### 6) Generate Final Security Report
```bash
python report_generator.py
```

Output:
- `outputs/report.html`

Open in browser for the SOC dashboard.

---

## 🚨 Detection Features

| Attack Type | Severity | Risk Score |
|------------|----------|------------|
| Port Scan | MEDIUM | 6/10 |
| Brute Force | HIGH | 9/10 |

Includes simulated response actions:

- BLOCK_IP_SIMULATION  
- REVIEW_FIREWALL_RULES_SIMULATION  

---

## 📸 Evidence Screenshots
- SYN scan packets (Port Scan)
- POST login attempts (Brute Force)
- TCP Conversations summary

All stored inside:

```
screenshots/
```

---

## ✅ Final Deliverables
- Attack simulation scripts
- PCAP evidence capture
- Automated detection engine
- JSON alerts + timeline
- Professional SOC-style HTML report
- Full printed documentation

---

## 👤 Author
**Majed Al-Domini**  
Threat & Vulnerability Analysis — Project 6  
February 2026

---

## ⚠️ Disclaimer
This project is for **educational purposes only** and was executed safely on localhost in a controlled environment.

