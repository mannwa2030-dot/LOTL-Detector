import unittest

class TestPerson3Imports(unittest.TestCase):

    def test_all_person3_modules_import(self):
        modules = [
            "response.alert_generator",
            "response.response_recommender",
            "response.response_policy",
            "response.containment",
            "forensic.evidence_manager",
            "forensic.process_evidence",
            "forensic.audit_evidence",
            "forensic.evidence_index",
            "incident_management.incident_manager",
            "incident_management.incident_history",
            "reporting.incident_report",
            "reporting.mitigation_flow",
            "dashboard.app",
        ]

        import importlib

        for module in modules:
            with self.subTest(module=module):
                importlib.import_module(module)


if __name__ == "__main__":
    unittest.main()
