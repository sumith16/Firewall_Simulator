import os
import tempfile
import unittest


_temp_dir = tempfile.TemporaryDirectory()
os.environ["FIREWALL_DB_PATH"] = os.path.join(_temp_dir.name, "test-firewall.db")
os.environ["FIREWALL_SECRET_KEY"] = "test-session-secret-key"

from app import app  # noqa: E402
from backend.utils import get_db  # noqa: E402


class FirewallAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        cls.client = app.test_client()

    def setUp(self):
        with get_db() as db:
            db.execute("DELETE FROM alerts")
            db.execute("DELETE FROM logs")
            db.execute("DELETE FROM packets")
            db.execute("UPDATE firewall_rules SET hit_count = 0")
            db.execute("UPDATE settings SET value = 'BLOCK' WHERE key = 'default_policy'")
            db.execute("UPDATE settings SET value = 'true' WHERE key IN ('firewall_enabled', 'logging_enabled')")
        self.client.post("/api/logout")

    def login(self):
        response = self.client.post("/api/login", json={"username": "admin", "password": "admin123"})
        self.assertEqual(response.status_code, 200)

    def check_packet(self, **overrides):
        packet = {
            "source_ip": "192.168.1.60",
            "destination_ip": "192.168.1.10",
            "protocol": "TCP",
            "source_port": 51000,
            "destination_port": 80,
            "packet_size": 512,
            "direction": "OUTBOUND",
            "payload": "Normal web request",
        }
        packet.update(overrides)
        return self.client.post("/api/packet/check", json=packet)

    def test_api_requires_session(self):
        self.assertEqual(self.client.get("/api/rules").status_code, 401)

    def test_login_and_first_match_allow(self):
        self.login()
        response = self.check_packet()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["data"]["decision"], "ALLOWED")
        self.assertEqual(response.json["data"]["matched_rule"]["name"], "Internal web access")

    def test_attacker_is_blocked_and_sensitive_access_alerted(self):
        self.login()
        response = self.check_packet(
            source_ip="45.33.32.156", destination_ip="192.168.1.30",
            destination_port=445, direction="INBOUND",
        )
        self.assertEqual(response.json["data"]["decision"], "BLOCKED")
        self.assertEqual(response.json["data"]["risk_level"], "CRITICAL")
        self.assertIsNotNone(response.json["data"]["alert"])

    def test_unmatched_packet_follows_default_block_policy(self):
        self.login()
        response = self.check_packet(destination_ip="198.51.100.99", destination_port=8080)
        self.assertEqual(response.json["data"]["decision"], "BLOCKED")
        self.assertIn("default policy is BLOCK", response.json["data"]["reason"])

    def test_invalid_packet_returns_clear_client_error(self):
        self.login()
        response = self.check_packet(source_ip="not-an-ip")
        self.assertEqual(response.status_code, 400)
        self.assertIn("valid IPv4 or IPv6", response.json["message"])

    def test_default_policy_can_be_changed_to_allow(self):
        self.login()
        changed = self.client.put("/api/settings", json={"settings": {"default_policy": "ALLOW"}})
        self.assertEqual(changed.status_code, 200)
        response = self.check_packet(destination_ip="198.51.100.99", destination_port=8080)
        self.assertEqual(response.json["data"]["decision"], "ALLOWED")


if __name__ == "__main__":
    unittest.main()
