import unittest
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from response.ip_blocking import recommend_ip_block


class TestIPBlocking(unittest.TestCase):

    def test_valid_high_severity_requires_approval(self):
        result = recommend_ip_block(
            "192.0.2.10", "HIGH", approved=False
        )
        self.assertEqual(result["status"], "AWAITING_APPROVAL")
        self.assertEqual(result["action"], "REVIEW_IP_BLOCK")
        self.assertFalse(result["firewall_modified"])

    def test_approval_is_recorded_without_firewall_change(self):
        result = recommend_ip_block(
            "192.0.2.10", "HIGH", approved=True
        )
        self.assertEqual(result["status"], "APPROVAL_RECORDED")
        self.assertTrue(result["approval_recorded"])
        self.assertFalse(result["firewall_modified"])

    def test_medium_severity_does_not_recommend_block(self):
        result = recommend_ip_block(
            "192.0.2.10", "MEDIUM"
        )
        self.assertEqual(result["action"], "NONE")
        self.assertFalse(result["firewall_modified"])

    def test_invalid_ip_is_rejected(self):
        with self.assertRaises(ValueError):
            recommend_ip_block("not-an-ip", "HIGH")

    def test_invalid_severity_is_rejected(self):
        with self.assertRaises(ValueError):
            recommend_ip_block("192.0.2.10", "CRITICAL")

    def test_invalid_approval_type_is_rejected(self):
        with self.assertRaises(ValueError):
            recommend_ip_block("192.0.2.10", "HIGH", approved="yes")


if __name__ == "__main__":
    unittest.main()
