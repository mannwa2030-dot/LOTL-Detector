import unittest
import uuid
from pathlib import Path
from dashboard.app import app
from forensic.evidence_manager import save_evidence, verify_evidence
from reporting.incident_report import generate_report


class TestPerson3Integration(unittest.TestCase):

    def test_dashboard_homepage(self):
        app.testing = True
        client = app.test_client()
        response = client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_evidence_save_and_verify(self):
        event = {
            "event_id": f"EVT-TEST-PERSON3-{uuid.uuid4().hex.upper()}",
            "command": "test-command",
            "pid": 999999,
            "ppid": 1,
            "timestamp": "2026-12-02T00:00:00Z"
        }

        path, evidence_hash = save_evidence(event)
        self.assertTrue(Path(path).exists())
        self.assertEqual(len(evidence_hash), 64)

        result = verify_evidence(str(path))
        self.assertTrue(result)

    def test_report_generation(self):
        incident = {
            "incident_id": "INC-TEST-PERSON3",
            "event_id": "EVT-TEST-PERSON3",
            "severity": "MEDIUM",
            "confidence": 0.75,
            "status": "OPEN"
        }

        report_path = Path(generate_report(incident))
        self.assertTrue(report_path.exists())


if __name__ == "__main__":
    unittest.main()
