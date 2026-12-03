import json
import hashlib
import uuid
from pathlib import Path

from response.alert_generator import generate_alert
from response.response_recommender import recommend_response
from response.response_policy import evaluate_response
from response.ip_blocking import recommend_ip_block

from forensic.evidence_manager import save_evidence, verify_evidence
from forensic.process_evidence import collect_process_evidence
from forensic.audit_evidence import collect_audit_evidence
from forensic.evidence_index import register_evidence

from incident_management.incident_manager import (
    create_incident,
    save_incident
)
from incident_management.incident_history import record_history

from reporting.incident_report import generate_report


def file_sha256(file_path):
    """Calculate a SHA-256 fingerprint for a collected evidence file."""
    return hashlib.sha256(Path(file_path).read_bytes()).hexdigest()


def process_incident(event):
    print("\n========== INCIDENT RESPONSE STARTED ==========")

    # 1. Generate alert
    print("\n[1] Generating alert...")
    alert = generate_alert(event)

    # 2. Evaluate response policy
    print("\n[2] Evaluating response policy...")
    policy = evaluate_response(event)
    print("Response level:", policy["response_level"])

    # 3. Generate recommendation
    print("\n[3] Generating recommendation...")
    recommendation = recommend_response(alert)

    # IP blocking is optional: never infer an address.
    source_ip = event.get("source_ip")

    if source_ip:
        try:
            ip_blocking = recommend_ip_block(
                source_ip,
                event["severity"],
                approved=False
            )
        except ValueError:
            ip_blocking = {
                "status": "INVALID_SOURCE_IP",
                "action": "NONE",
                "approval_recorded": False,
                "firewall_modified": False,
                "message": "The supplied source IP address is invalid."
            }
    else:
        ip_blocking = {
            "status": "SOURCE_IP_UNAVAILABLE",
            "action": "NONE",
            "approval_recorded": False,
            "firewall_modified": False,
            "message": (
                "No source IP was supplied by the event collector. "
                "IP blocking cannot be recommended."
            )
        }

    # 4. Preserve and verify original event evidence
    print("\n[4] Saving original event evidence...")
    evidence_files = []
    evidence_records = []

    path, evidence_hash = save_evidence(event)
    evidence_files.append(str(path))

    try:
        event_verified = bool(verify_evidence(str(path)))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        event_verified = False
        print("Evidence verification error:", error)

    evidence_records.append({
        "evidence_type": "original_event",
        "file_path": str(path),
        "sha256": evidence_hash,
        "verified": event_verified
    })

    print("Event evidence:", path)
    print("SHA-256:", evidence_hash)
    print("Integrity verified:", event_verified)

    # 5. Collect process evidence
    print("\n[5] Collecting process evidence...")
    try:
        process_path, process_data = collect_process_evidence(event["pid"])
        evidence_files.append(str(process_path))

        process_verified = bool(verify_evidence(str(process_path)))

        evidence_records.append({
            "evidence_type": "process",
            "file_path": str(process_path),
            "sha256": file_sha256(process_path),
            "verified": process_verified
        })

        print("Process evidence integrity verified:", process_verified)

        print("Process evidence saved:", process_path)
    except (OSError, ValueError, KeyError) as error:
        print("Process evidence unavailable:", error)

    # 6. Collect audit evidence
    print("\n[6] Collecting audit evidence...")
    try:
        audit_path, audit_data = collect_audit_evidence(
            event["pid"],
            event["event_id"]
        )
        evidence_files.append(str(audit_path))

        audit_verified = bool(verify_evidence(str(audit_path)))

        evidence_records.append({
            "evidence_type": "audit",
            "file_path": str(audit_path),
            "sha256": file_sha256(audit_path),
            "verified": audit_verified
        })

        print("Audit evidence integrity verified:", audit_verified)

        print("Audit evidence saved:", audit_path)
    except (OSError, ValueError, KeyError) as error:
        print("Audit evidence unavailable:", error)

    # 7. Create and persist the complete incident record
    print("\n[7] Creating incident...")

    incident = create_incident(
        alert,
        evidence_files=evidence_files,
        recommendation=(
            policy["recommended_action"] + " | " +
            recommendation["message"]
        )
    )

    incident["response_level"] = policy["response_level"]
    incident["containment_executed"] = False
    incident["evidence_hash"] = evidence_hash
    incident["evidence_verified"] = event_verified
    incident["ip_blocking"] = ip_blocking
    incident["evidence_verification"] = evidence_records

    # Persist the updated incident snapshot.
    save_incident(incident)

    record_history(
        incident["incident_id"],
        "IP_BLOCKING_REVIEW",
        details=ip_blocking
    )

    # 8. Register evidence and record incident history
    print("\n[8] Updating incident history and evidence index...")

    record_history(
        incident["incident_id"],
        "INCIDENT_CREATED",
        details={
            "event_id": event["event_id"],
            "severity": incident["severity"],
            "response_level": incident["response_level"]
        }
    )

    for item in evidence_records:
        register_evidence(
            incident_id=incident["incident_id"],
            event_id=event["event_id"],
            evidence_type=item["evidence_type"],
            file_path=item["file_path"],
            sha256=item["sha256"],
            verified=item["verified"]
        )

        record_history(
            incident["incident_id"],
            "EVIDENCE_REGISTERED",
            details=item
        )

    record_history(
        incident["incident_id"],
        "EVIDENCE_VERIFICATION_COMPLETED",
        details={
            "event_evidence_verified": event_verified
        }
    )

    # 9. Generate report using the updated incident
    print("\n[9] Generating incident report...")
    report_path = generate_report(incident)

    with open(report_path, "r", encoding="utf-8") as report_file:
        report = json.load(report_file)

    # Include the IP review result in the downloadable report.
    report["ip_blocking"] = ip_blocking

    with open(report_path, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=4)

    print("IP blocking status:", ip_blocking["status"])
    print("Report saved:", report_path)
    print("\n========== WORKFLOW COMPLETED ==========")

    return {
        "alert": alert,
        "policy": policy,
        "recommendation": recommendation,
        "evidence_files": evidence_files,
        "evidence_hash": evidence_hash,
        "evidence_verified": event_verified,
        "incident": incident,
        "report": report
    }


if __name__ == "__main__":
    sample_event = {
        "event_id": f"EVT-FLOW-{uuid.uuid4().hex[:12].upper()}",
        "timestamp": "2026-12-02T10:00:00Z",
        "command": "python3 suspicious.py",
        "pid": 1,
        "ppid": 0,
        "detection_reason": "Test event for forensic integration",
        "severity": "HIGH",
        "confidence": 0.98,
        "risk_score": 95
    }

    process_incident(sample_event)
