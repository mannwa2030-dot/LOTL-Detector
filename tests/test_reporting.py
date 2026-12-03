import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reporting.incident_report import generate_report


class TestIncidentReport(unittest.TestCase):

    def test_report_uses_incident_manager_field_names(self):
        incident = {
            "incident_id": "INC-TEST-001",
            "event_id": "EVT-TEST-001",
            "created_at": "2026-12-02T10:00:00Z",
            "suspicious_command": "TEST_COMMAND",
            "pid": 1234,
            "ppid": 100,
            "severity": "HIGH",
            "confidence": 0.95,
            "risk_score": 85,
            "status": "OPEN",
            "evidence_verified": True
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "reporting.incident_report.REPORT_DIR",
                Path(temp_dir)
            ):
                output = Path(generate_report(incident))
                report = json.loads(output.read_text())

        self.assertEqual(report["timestamp"], incident["created_at"])
        self.assertEqual(
            report["suspicious_command"],
            incident["suspicious_command"]
        )
        self.assertEqual(report["pid"], 1234)
        self.assertTrue(report["evidence_verified"])

    def test_missing_incident_id_is_rejected(self):
        with self.assertRaises(ValueError):
            generate_report({"severity": "LOW"})


if __name__ == "__main__":
    unittest.main()
