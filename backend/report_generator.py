from datetime import datetime

from backend.utils import get_db


def generate_summary():
    with get_db() as db:
        totals = db.execute(
            """SELECT COUNT(*) AS total,
            SUM(CASE WHEN decision = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed,
            SUM(CASE WHEN decision = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked,
            SUM(CASE WHEN risk_level IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS threats
            FROM packets"""
        ).fetchone()
        alerts = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        top_sources = db.execute(
            "SELECT source_ip, COUNT(*) AS total FROM packets WHERE decision = 'BLOCKED' GROUP BY source_ip ORDER BY total DESC LIMIT 5"
        ).fetchall()
    return "\n".join([
        "ADVANCED FIREWALL SIMULATION - SECURITY SUMMARY",
        "Generated: {}".format(datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        "",
        "Packets processed: {}".format(totals["total"] or 0),
        "Allowed: {}".format(totals["allowed"] or 0),
        "Blocked: {}".format(totals["blocked"] or 0),
        "High/Critical risk packets: {}".format(totals["threats"] or 0),
        "Alerts generated: {}".format(alerts),
        "",
        "Top blocked sources:",
        *(["- {}: {}".format(row["source_ip"], row["total"]) for row in top_sources] or ["- No blocked traffic recorded."]),
        "",
        "This report summarizes simulated traffic only; it is not a real-world network assessment.",
    ])
