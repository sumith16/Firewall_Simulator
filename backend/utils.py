import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from werkzeug.security import generate_password_hash


ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("FIREWALL_DB_PATH", ROOT / "database" / "firewall.db"))
DEFAULT_SETTINGS = {
    "firewall_enabled": "true",
    "default_policy": "BLOCK",
    "logging_enabled": "true",
    "alert_threshold": "HIGH",
    "port_scan_threshold": "5",
    "ping_flood_threshold": "8",
    "simulation_speed": "MEDIUM",
}


@contextmanager
def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    schema = (ROOT / "database" / "schema.sql").read_text(encoding="utf-8")
    with get_db() as db:
        db.executescript(schema)
        db.execute(
            "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
            ("admin", generate_password_hash("admin123")),
        )
        db.executemany(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
            DEFAULT_SETTINGS.items(),
        )
        if db.execute("SELECT COUNT(*) FROM firewall_rules").fetchone()[0] == 0:
            seed_sample_rules(db)


def seed_sample_rules(db):
    examples = [
        ("Trusted office web access", "Office IP may reach public web services on the web server.", "ALLOW", "203.0.113.10", "192.168.1.10", "TCP", "ANY", "80,443", "INBOUND", 10),
        ("Internal web access", "Internal subnet may reach the web server over HTTP.", "ALLOW", "192.168.1.0/24", "192.168.1.10", "TCP", "ANY", "80", "BOTH", 20),
        ("Block known attacker", "Deny all simulated traffic from the example attacker.", "BLOCK", "45.33.32.156", "ANY", "ANY", "ANY", "ANY", "BOTH", 30),
        ("Protect database", "Prevent external access to the database service.", "BLOCK", "ANY", "192.168.1.20", "TCP", "ANY", "3306", "INBOUND", 40),
        ("Protect file server", "Prevent external access to SMB file sharing.", "BLOCK", "ANY", "192.168.1.30", "TCP", "ANY", "445", "INBOUND", 50),
        ("Block external SSH", "SSH administration is not exposed to the Internet.", "BLOCK", "ANY", "192.168.1.0/24", "TCP", "ANY", "22", "INBOUND", 60),
        ("Internal DNS", "Allow internal devices to query the public DNS resolver.", "ALLOW", "192.168.1.0/24", "8.8.8.8", "UDP", "ANY", "53", "OUTBOUND", 70),
    ]
    db.executemany(
        """INSERT INTO firewall_rules
        (name, description, action, source_ip, destination_ip, protocol,
         source_port, destination_port, direction, priority)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        examples,
    )


def get_settings(db):
    settings = dict(DEFAULT_SETTINGS)
    settings.update({row["key"]: row["value"] for row in db.execute("SELECT key, value FROM settings")})
    return settings
