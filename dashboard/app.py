import json
import hashlib
from collections import deque
from pathlib import Path
from flask import Flask, render_template_string, render_template
from flask import send_file, abort

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"


def read_jsonl(filename, limit=500):
    """Read only the latest JSONL records to keep dashboard refreshes bounded."""
    path = LOG_DIR / filename

    if not path.is_file() or limit <= 0:
        return []

    records = deque(maxlen=limit)

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    records.append(record)
            except json.JSONDecodeError:
                continue

    return list(records)


def read_incidents(limit=500):
    """Keep actual incident records and retain the latest update per incident."""
    records = read_jsonl("incidents.jsonl", limit=limit)
    latest_by_id = {}

    for item in records:
        incident_id = item.get("incident_id")
        if not incident_id:
            continue

        latest_by_id[incident_id] = item

    return list(latest_by_id.values())[-limit:]


def verify_evidence_record(item):
    """Independently verify an indexed evidence file using SHA-256."""
    file_path = item.get("file_path")
    indexed_hash = item.get("sha256")

    if not file_path or not indexed_hash:
        return "Verification pending"

    try:
        evidence_path = Path(file_path).resolve()
        trusted_dir = (BASE_DIR / "storage" / "evidence").resolve()

        if not evidence_path.is_relative_to(trusted_dir):
            return "Verification pending"

        if not evidence_path.is_file():
            return "Verification pending"

        with evidence_path.open("r", encoding="utf-8") as file:
            evidence = json.load(file)

        stored_hash = evidence.get("sha256_hash")
        if not stored_hash:
            return "Verification failed"

        evidence.pop("sha256_hash")

        canonical_data = json.dumps(
            evidence,
            sort_keys=True,
            separators=(",", ":")
        )

        calculated_hash = hashlib.sha256(
            canonical_data.encode("utf-8")
        ).hexdigest()

        if calculated_hash == stored_hash == indexed_hash:
            return "Independently verified"

        return "Verification failed"

    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return "Verification failed"


def read_reports():
    reports = []

    if REPORT_DIR.exists():
        for path in sorted(REPORT_DIR.glob("*_report.json")):
            try:
                with path.open("r", encoding="utf-8") as file:
                    reports.append(json.load(file))
            except (json.JSONDecodeError, OSError):
                continue

    return reports


@app.route("/")
def dashboard():
    events = read_jsonl("events.jsonl")
    alerts = read_jsonl("alerts.jsonl")
    incidents = read_incidents()
    evidence = read_jsonl("evidence_index.jsonl")
    reports = read_reports()

    severity_counts = {
        level: sum(
            1 for item in alerts
            if str(item.get("severity", "")).upper() == level
        )
        for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    }

    critical = severity_counts["CRITICAL"]
    high = severity_counts["HIGH"]

    ip_reviews = [
        {
            "incident_id": item.get("incident_id", "UNKNOWN"),
            "review": item.get("ip_blocking") or {}
        }
        for item in reports[-10:][::-1]
    ]

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <title>LOTL-Detector Security Dashboard</title>
    <meta http-equiv="refresh" content="15">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #101827;
            color: #e5e7eb;
            margin: 25px;
        }
        h1, h2 { color: #60a5fa; }
        h3 { color: #bfdbfe; }
        .cards {
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
        }
        .card, section {
            background: #1e293b;
            padding: 18px;
            border-radius: 10px;
            margin-bottom: 20px;
        }
        .card { min-width: 145px; }
        .card h2 { margin: 0 0 8px; }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 12px;
            background: #1e293b;
        }
        th, td {
            padding: 10px;
            border-bottom: 1px solid #475569;
            text-align: left;
            overflow-wrap: anywhere;
        }
        th { color: #93c5fd; }
        a { color: #7dd3fc; }
        .status { color: #4ade80; }
        .warning { color: #fbbf24; }
        .muted { color: #cbd5e1; }
        .guidance li { margin: 10px 0; }
        .table-wrap { overflow-x: auto; }
    </style>
</head>
<body>
    <h1>LOTL-Detector Security Dashboard</h1>
    <p class="muted">
        Linux Living-off-the-Land Detection System |
        Refresh interval: 15 seconds
    </p>

    <section id="overview">
        <h2>1. Dashboard Overview</h2>
        <div class="cards">
            <div class="card"><h2>{{ events|length }}</h2>Events</div>
            <div class="card"><h2>{{ alerts|length }}</h2>Detected Alerts</div>
            <div class="card"><h2>{{ incidents|length }}</h2>Incidents</div>
            <div class="card"><h2>{{ critical }}</h2>Critical Response Levels</div>
            <div class="card"><h2>{{ high }}</h2>High Alerts</div>
            <div class="card"><h2>{{ reports|length }}</h2>Reports Generated</div>
        </div>
    </section>

    <section id="system-health">
        <h2>System Health</h2>
        <p class="warning">
            Service health has not been checked by the dashboard.
        </p>
        <div class="table-wrap">
        <table>
            <tr><th>Component</th><th>Status</th></tr>
            <tr><td>auditd</td><td>Not checked</td></tr>
            <tr><td>Event Receiver</td><td>Not configured / not verified</td></tr>
            <tr><td>Monitoring Service</td><td>Not configured / not verified</td></tr>
        </table>
        </div>
    </section>

    <section id="monitoring">
        <h2>2. Live Monitoring</h2>
        <p class="muted">
            Latest available structured event records. This page refreshes
            periodically; it does not establish a live streaming connection.
        </p>
        {% if not events %}
        <p class="warning">
            Event feed unavailable: no structured event records are currently
            available. Alert records are displayed separately below.
        </p>
        {% endif %}
        <div class="table-wrap">
        <table>
            <tr><th>Event ID</th><th>Timestamp</th><th>Command</th><th>PID</th></tr>
            {% for item in events[-10:]|reverse %}
            <tr>
                <td>{{ item.get("event_id", "-") }}</td>
                <td>{{ item.get("timestamp", "-") }}</td>
                <td>{{ item.get("command", "-") }}</td>
                <td>{{ item.get("pid", "-") }}</td>
            </tr>
            {% else %}
            <tr><td colspan="4">No structured event records available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="severity-distribution">
        <h2>Threat Severity Distribution</h2>
        <div class="table-wrap">
        <table>
            <tr><th>Severity</th><th>Alert Count</th></tr>
            {% for level in ["LOW", "MEDIUM", "HIGH", "CRITICAL"] %}
            <tr>
                <td>{{ level }}</td>
                <td>{{ severity_counts[level] }}</td>
            </tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="threats">
        <h2>3. Threat Detection</h2>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Event ID</th><th>Command</th><th>Severity</th>
                <th>Confidence</th><th>Detection Reason</th>
            </tr>
            {% for item in alerts[-15:]|reverse %}
            <tr>
                <td>{{ item.get("event_id", "-") }}</td>
                <td>{{ item.get("command", "-") }}</td>
                <td>{{ item.get("severity", "-") }}</td>
                <td>
                    {% if item.get("confidence") is number %}
                        {{ "%.1f"|format(item.get("confidence") * 100) }}%
                    {% else %}
                        -
                    {% endif %}
                </td>
                <td>{{ item.get("detection_reason", "-") }}</td>
            </tr>
            {% else %}
            <tr><td colspan="5">No alerts available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="lotl-categories">
        <h2>4. LOTL Category Coverage</h2>
        <p class="warning">
            Dedicated detection rules are not present in this project copy.
            Counts and severity are therefore not evaluated.
        </p>
        <div class="table-wrap">
        <table>
            <tr>
                <th>LOTL Category</th>
                <th>Implementation Status</th>
                <th>Match Count</th>
                <th>Last Timestamp</th>
                <th>Severity</th>
                <th>Related Incident</th>
            </tr>
            {% for category in [
                "Download-and-Execute",
                "Encoded Payload Execution",
                "Reverse Shells",
                "Log Tampering",
                "Cron-Based Persistence"
            ] %}
            <tr>
                <td>{{ category }}</td>
                <td>Not implemented / not verified</td>
                <td>Not evaluated</td>
                <td>-</td>
                <td>-</td>
                <td>-</td>
            </tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="risk">
        <h2>5. Risk Assessment</h2>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Event ID</th><th>Severity</th>
                <th>Confidence</th><th>Risk Score</th>
            </tr>
            {% for item in alerts[-15:]|reverse %}
            <tr>
                <td>{{ item.get("event_id", "-") }}</td>
                <td>{{ item.get("severity", "-") }}</td>
                <td>
                    {% if item.get("confidence") is number %}
                        {{ "%.1f"|format(item.get("confidence") * 100) }}%
                    {% else %}
                        -
                    {% endif %}
                </td>
                <td>{{ item.get("risk_score", "-") }}</td>
            </tr>
            {% else %}
            <tr><td colspan="4">No risk records available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="detection-performance">
        <h2>5. Detection Performance</h2>
        <p class="warning">
            Not evaluated yet. No labelled evaluation dataset with known
            expected outcomes is currently available.
        </p>
        <div class="table-wrap">
            <table>
                <tr><th>Metric</th><th>Status</th></tr>
                <tr><td>True Positives</td><td>Not evaluated</td></tr>
                <tr><td>False Positives</td><td>Not evaluated</td></tr>
                <tr><td>False Negatives</td><td>Not evaluated</td></tr>
                <tr><td>True Negatives</td><td>Not evaluated</td></tr>
                <tr><td>Precision</td><td>Not evaluated</td></tr>
                <tr><td>Recall</td><td>Not evaluated</td></tr>
                <tr><td>F1 Score</td><td>Not evaluated</td></tr>
                <tr><td>Accuracy</td><td>Not evaluated</td></tr>
                <tr><td>False Positive Rate</td><td>Not evaluated</td></tr>
            </table>
        </div>
    </section>

    <section id="incidents">
        <h2>6. Incident Timeline and Status</h2>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Incident ID</th><th>Event ID</th>
                <th>Created</th><th>Status</th><th>Severity</th>
                <th>Suspicious Command</th><th>PID</th><th>PPID</th>
                <th>Confidence</th><th>Risk Score</th>
                <th>Detection Reason</th><th>Recommended Response</th>
                <th>Action Performed</th>
            </tr>
            {% for item in incidents[-15:]|reverse %}
            <tr>
                <td>{{ item.get("incident_id", "-") }}</td>
                <td>{{ item.get("event_id", "-") }}</td>
                <td>{{ item.get("created_at", "-") }}</td>
                <td>{{ item.get("status", "OPEN") }}</td>
                <td>{{ item.get("severity", "-") }}</td>
                <td>{{ item.get("suspicious_command", "-") }}</td>
                <td>{{ item.get("pid", "-") }}</td>
                <td>{{ item.get("ppid", "-") }}</td>
                <td>
                    {% if item.get("confidence") is number %}
                        {{ "%.1f"|format(item.get("confidence") * 100) }}%
                    {% else %}-{% endif %}
                </td>
                <td>{{ item.get("risk_score", "-") }}</td>
                <td>{{ item.get("detection_reason", "-") }}</td>
                <td>{{ item.get("recommendation", "-") }}</td>
                <td>{{ item.get("action_performed", "No automatic action") }}</td>
            </tr>
            {% else %}
            <tr><td colspan="12">No incidents available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="forensics">
        <h2>6. Forensic Evidence Index</h2>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Incident ID</th><th>Event ID</th><th>Evidence Type</th>
                <th>Verified</th><th>SHA-256 Present</th><th>File</th>
            </tr>
            {% for item in evidence[-20:]|reverse %}
            <tr>
                <td>{{ item.get("incident_id", "-") }}</td>
                <td>{{ item.get("event_id", "-") }}</td>
                <td>{{ item.get("evidence_type", "-") }}</td>
                <td>{{ verify_evidence_record(item) }}</td>
                <td>{{ "Yes" if item.get("sha256") else "No" }}</td>
                <td>{{ item.get("file_path", "-") }}</td>
            </tr>
            {% else %}
            <tr><td colspan="6">No indexed evidence available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="response">
        <h2>7. Response and Containment Review</h2>
        <p class="muted">
            Containment and IP restriction are displayed as recommendations
            and approval records. This dashboard does not execute containment.
        </p>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Incident</th><th>Response Level</th>
                <th>Action Performed</th><th>Containment Executed</th>
                <th>IP Review Status</th>
            </tr>
            {% for item in reports[-15:]|reverse %}
            <tr>
                <td>{{ item.get("incident_id", "-") }}</td>
                <td>{{ item.get("response_level", "-") }}</td>
                <td>{{ item.get("action_performed", "-") }}</td>
                <td>{{ item.get("containment_executed", false) }}</td>
                <td>{{ (item.get("ip_blocking") or {}).get("status", "NOT_RECORDED") }}</td>
            </tr>
            {% else %}
            <tr><td colspan="5">No response records available.</td></tr>
            {% endfor %}
        </table>
        </div>

        <h3>IP Blocking Review — Simulation Only</h3>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Incident</th><th>IP</th><th>Status</th>
                <th>Approval Recorded</th><th>Firewall Modified</th>
            </tr>
            {% for item in ip_reviews %}
            {% set review = item.review %}
            <tr>
                <td>{{ item.incident_id }}</td>
                <td>{{ review.get("ip_address", "Unavailable") }}</td>
                <td>{{ review.get("status", "SOURCE_IP_UNAVAILABLE") }}</td>
                <td>{{ review.get("approval_recorded", false) }}</td>
                <td>{{ review.get("firewall_modified", false) }}</td>
            </tr>
            {% else %}
            <tr><td colspan="5">No IP review records available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>

    <section id="guidance" class="guidance">
        <h2>8. Mitigation Guidance</h2>
        <ul>
            <li><b>LOW:</b> Record the event and continue monitoring.</li>
            <li><b>MEDIUM:</b> Generate an alert and investigate the event.</li>
            <li><b>HIGH:</b> Preserve forensic evidence and request
                administrator review before any containment decision.</li>
            <li><b>CRITICAL response level:</b> Prioritize incident review,
                preserve evidence, and follow the approved response process.</li>
        </ul>
        <p class="warning">
            This dashboard is for monitoring and review. It does not terminate
            processes or modify firewall rules.
        </p>
    </section>

    <section id="flowchart">
        <h2>9. Mitigation Flowchart</h2>
        <p><a href="/mitigation-flow">Open mitigation workflow flowchart</a></p>
    </section>

    <section id="reports">
        <h2>10. Downloadable Incident Reports</h2>
        <div class="table-wrap">
        <table>
            <tr>
                <th>Incident ID</th><th>Response Level</th>
                <th>Evidence Verified</th><th>Download</th>
            </tr>
            {% for item in reports[-20:]|reverse %}
            <tr>
                <td>{{ item.get("incident_id", "-") }}</td>
                <td>{{ item.get("response_level", "-") }}</td>
                <td>{{ item.get("evidence_verified", false) }}</td>
                <td>
                    <a href="/reports/{{ item.get('incident_id', '') }}/download">
                        Download JSON
                    </a>
                </td>
            </tr>
            {% else %}
            <tr><td colspan="4">No reports available.</td></tr>
            {% endfor %}
        </table>
        </div>
    </section>
</body>
</html>
    """,
        events=events,
        alerts=alerts,
        incidents=incidents,
        evidence=evidence,
        reports=reports,
        critical=critical,
        high=high,
        severity_counts=severity_counts,
        ip_reviews=ip_reviews,
        verify_evidence_record=verify_evidence_record
    )


@app.route("/reports/<incident_id>/download")
def download_report(incident_id):
    if not incident_id or "/" in incident_id or "\\" in incident_id:
        abort(400)

    report_file = REPORT_DIR / f"{incident_id}_report.json"

    if not report_file.is_file():
        abort(404)

    return send_file(
        report_file,
        as_attachment=True,
        download_name=f"{incident_id}_report.json",
        mimetype="application/json"
    )


@app.route("/mitigation-flow")
def mitigation_flow():
    return render_template("mitigation_flow.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
