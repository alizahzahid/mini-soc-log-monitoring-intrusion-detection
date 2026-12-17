
from flask import Flask, render_template, request, jsonify, send_file
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict
import json, re, io, csv

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
ROOT = Path(__file__).resolve().parent
SAMPLE_LOG = ROOT / "sample_logs" / "auth.log"

FAILED_RE = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?:Failed password|authentication failure).*?(?:from\s+)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE
)
PORT_RE = re.compile(r"(?:port|dpt=)\s*(\d{1,5})", re.IGNORECASE)
IP_RE = re.compile(r"(?:src=|from\s+)(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE)
SUSPICIOUS_RE = re.compile(r"permission denied|unauthorized|access denied|suspicious file|/etc/shadow", re.IGNORECASE)

MONTHS = {m: i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1
)}

def parse_timestamp(month, day, clock):
    now = datetime.now()
    try:
        return datetime(now.year, MONTHS[month.title()], int(day),
                        *[int(x) for x in clock.split(":")])
    except Exception:
        return now

def parse_lines(lines):
    events = []
    for idx, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        # Accept JSONL records for portable lab/synthetic network events.
        try:
            obj = json.loads(line)
            ts = datetime.fromisoformat(obj.get("timestamp", datetime.now().isoformat()))
            events.append({
                "timestamp": ts, "type": str(obj.get("event", "log")).lower(),
                "ip": obj.get("src_ip", "unknown"), "port": obj.get("port"),
                "message": obj.get("message", line), "line": idx
            })
            continue
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

        match = FAILED_RE.search(line)
        if match:
            events.append({
                "timestamp": parse_timestamp(match.group("month"), match.group("day"), match.group("time")),
                "type": "failed_login", "ip": match.group("ip"),
                "port": 22, "message": line, "line": idx
            })
            continue
        ip_match = IP_RE.search(line)
        port_match = PORT_RE.search(line)
        if port_match:
            events.append({
                "timestamp": datetime.now(), "type": "port_scan",
                "ip": ip_match.group(1) if ip_match else "unknown",
                "port": int(port_match.group(1)), "message": line, "line": idx
            })
        elif SUSPICIOUS_RE.search(line):
            events.append({
                "timestamp": datetime.now(), "type": "suspicious_access",
                "ip": ip_match.group(1) if ip_match else "unknown",
                "port": None, "message": line, "line": idx
            })
        else:
            events.append({
                "timestamp": datetime.now(), "type": "other",
                "ip": ip_match.group(1) if ip_match else "unknown",
                "port": int(port_match.group(1)) if port_match else None,
                "message": line, "line": idx
            })
    return events

def detect(events):
    alerts = []
    failed_by_ip = defaultdict(list)
    ports_by_ip = defaultdict(set)
    for e in events:
        if e["type"] == "failed_login":
            failed_by_ip[e["ip"]].append(e)
        if e["type"] == "port_scan" and e.get("port") is not None:
            ports_by_ip[e["ip"]].add(int(e["port"]))
        if e["type"] == "suspicious_access":
            alerts.append({
                "severity": "medium", "rule": "Suspicious file/access activity",
                "source": e["ip"], "time": e["timestamp"].strftime("%H:%M:%S"),
                "detail": e["message"][:180]
            })

    for ip, group in failed_by_ip.items():
        group.sort(key=lambda x: x["timestamp"])
        left = 0
        for right, event in enumerate(group):
            while group[left]["timestamp"] < event["timestamp"] - timedelta(minutes=1):
                left += 1
            count = right - left + 1
            if count > 5:
                alerts.append({
                    "severity": "critical", "rule": "Brute-force login pattern",
                    "source": ip, "time": event["timestamp"].strftime("%H:%M:%S"),
                    "detail": f"{count} failed login attempts within one minute."
                })
                break

    for ip, ports in ports_by_ip.items():
        if len(ports) > 20:
            alerts.append({
                "severity": "high", "rule": "Port-scan pattern",
                "source": ip, "time": datetime.now().strftime("%H:%M:%S"),
                "detail": f"{len(ports)} distinct destination ports observed."
            })

    for e in events:
        if e["type"] == "failed_login" and (e["timestamp"].hour < 6 or e["timestamp"].hour >= 22):
            alerts.append({
                "severity": "medium", "rule": "Off-hours login anomaly",
                "source": e["ip"], "time": e["timestamp"].strftime("%H:%M:%S"),
                "detail": "Failed login activity occurred between 22:00 and 05:59."
            })
            break
    # Remove duplicate brute-force alerts by rule/source.
    seen, unique = set(), []
    for a in alerts:
        key = (a["rule"], a["source"])
        if key not in seen:
            seen.add(key); unique.append(a)
    return unique

def summarize(events, alerts):
    counts = defaultdict(int)
    for e in events:
        counts[e["type"]] += 1
    return {
        "total": len(events),
        "failed": counts["failed_login"],
        "ports": len([e for e in events if e["type"] == "port_scan"]),
        "suspicious": counts["suspicious_access"],
        "alerts": len(alerts),
        "critical": sum(a["severity"] == "critical" for a in alerts),
        "high": sum(a["severity"] == "high" for a in alerts),
        "medium": sum(a["severity"] == "medium" for a in alerts),
        "other": counts["other"]
    }

def analyze(text):
    events = parse_lines(text.splitlines())
    alerts = detect(events)
    stats = summarize(events, alerts)
    timeline = defaultdict(int)
    for e in events:
        timeline[e["timestamp"].strftime("%H:%M")] += 1
    return {
        "stats": stats,
        "alerts": alerts,
        "events": [{
            "time": e["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "type": e["type"], "source": e["ip"], "port": e["port"],
            "message": e["message"][:220], "line": e["line"]
        } for e in events[-100:]],
        "timeline": [{"time": k, "count": v} for k, v in sorted(timeline.items())[-12:]]
    }

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    if "file" in request.files and request.files["file"].filename:
        uploaded = request.files["file"]
        if not uploaded.filename.lower().endswith((".log", ".txt", ".jsonl")):
            return jsonify({"error": "Upload a .log, .txt, or .jsonl file."}), 400
        raw = uploaded.read().decode("utf-8", errors="replace")
        result = analyze(raw)
        result["filename"] = uploaded.filename
        return jsonify(result)
    payload = request.get_json(silent=True) or {}
    if payload.get("sample"):
        raw = SAMPLE_LOG.read_text(encoding="utf-8")
    elif "text" in payload:
        raw = str(payload["text"])
    else:
        return jsonify({"error": "Choose a log file or load the sample dataset."}), 400
    result = analyze(raw)
    result["filename"] = "Sample auth.log" if payload.get("sample") else "Pasted log data"
    return jsonify(result)

@app.route("/api/sample")
def api_sample():
    return jsonify({"text": SAMPLE_LOG.read_text(encoding="utf-8")})

@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "Mini SOC Log Analyzer"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
