# Mini SOC — Log Monitoring & Intrusion Detection System

A beginner-friendly, defensive Security Operations Center (SOC) portfolio project. It uses **Python + Flask** to parse Linux-style authentication logs and JSONL network telemetry, detect suspicious patterns, and display alerts in a dashboard.

## Features

- Dashboard with event, failed-login, port-observation, and alert counters.
- Upload `.log`, `.txt`, or `.jsonl` log files.
- Load included synthetic sample logs.
- Brute-force heuristic: more than 5 failed SSH logins from one source within a rolling 1-minute window.
- Port-scan heuristic: more than 20 distinct destination ports observed for one source.
- Off-hours anomaly: failed login activity between 22:00 and 05:59 (server local time).
- Suspicious file/access pattern matching (e.g. permission denied and sensitive-file access).
- Recent event table, severity labels, timeline visualization, and toast notifications.

## Important scope and limitations

This is a **learning prototype**, not a production SIEM, endpoint agent, firewall, or automatic blocking tool. It analyzes logs supplied by the user; it does not execute attacks, scan networks, block IPs, or connect to Wazuh/Splunk. The included data is synthetic and safe to use for demonstrations. Detection counts are heuristic and do not establish that an attack was successfully blocked. The sample is designed to demonstrate rule behavior, not to claim a measured detection rate.

## Requirements

- Windows 10/11, macOS, or Linux
- Python 3.10+
- A modern browser

## Run on Windows

1. Extract the ZIP file.
2. Open the extracted `mini_soc_project` folder.
3. Double-click `Run.bat`.
4. Wait for Flask to start.
5. Open `http://127.0.0.1:5000`.

## Run manually

```bash
python -m venv venv
# Windows PowerShell:
venv\Scripts\Activate.ps1
# macOS/Linux:
# source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then visit `http://127.0.0.1:5000`.

## Try the sample data

Click **Load sample dataset** in the dashboard. The project loads `sample_logs/auth.log`, parses the events, applies the detection rules, and renders the results. You can also upload `sample_logs/network.jsonl` to demonstrate the port-scan heuristic.

## Log formats

### Linux authentication log example

```text
Dec 17 00:14:02 lab-ubuntu sshd[1001]: Failed password for invalid user admin from 192.168.56.20 port 2201 ssh2
```

### JSON Lines network event example

```json
{"timestamp":"2026-12-17T01:02:03","event":"port_scan","src_ip":"192.168.56.30","port":443,"message":"Synthetic lab telemetry"}
```

## Project structure

```text
mini_soc_project/
├── app.py
├── requirements.txt
├── Run.bat
├── README.md
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/dashboard.js
└── sample_logs/
    ├── auth.log
    └── network.jsonl
```

## Suggested next improvements

- Add unit tests for parser and detection rules.
- Add persistent SQLite storage and case history.
- Add configurable rule thresholds.
- Add a read-only Wazuh/Splunk export or integration.
- Add authentication and CSRF protection before exposing beyond localhost.
- Add timezone-aware timestamps and structured audit logging.

## CV wording — use only after you have personally tested and validated it

**Mini SOC — Log Monitoring & Intrusion Detection System | Personal Project**  
Developed a Python/Flask dashboard that parses Linux-style authentication logs and synthetic network telemetry, flags brute-force, port-scan, off-hours, and suspicious-access patterns, and visualizes security events. Implemented rule-based detection and log upload workflows for a local learning lab.

Do not claim “500+ log entries”, “89% detection rate”, or “blocked attacks” unless you run a documented test with a labelled dataset and measure those results yourself.
