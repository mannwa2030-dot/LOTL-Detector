import unittest
from dashboard.app import app


class TestDashboardRoutes(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

    def test_main_dashboard_route_exists(self):
        response = self.client.get("/")
        self.assertNotEqual(response.status_code, 404)

    def test_mitigation_flow_route_exists(self):
        response = self.client.get("/mitigation-flow")
        self.assertNotEqual(response.status_code, 404)

    def test_report_download_route_exists(self):
        rules = [
            rule.rule for rule in app.url_map.iter_rules()
        ]
        self.assertIn(
            "/reports/<incident_id>/download",
            rules
        )


if __name__ == "__main__":
    unittest.main()
