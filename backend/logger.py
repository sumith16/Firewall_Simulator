import csv
import io

from backend.utils import get_db


LOG_QUERY = """SELECT p.* FROM logs l JOIN packets p ON p.id = l.packet_id"""


def fetch_logs(filters=None):
    filters = filters or {}
    clauses, values = [], []
    for field in ("decision", "protocol", "risk_level", "attack_type"):
        value = filters.get(field)
        if value:
            clauses.append("p.{} = ?".format(field))
            values.append(value.upper() if field in ("decision", "protocol", "risk_level") else value)
    if filters.get("ip"):
        clauses.append("(p.source_ip LIKE ? OR p.destination_ip LIKE ?)")
        values.extend(["%{}%".format(filters["ip"])] * 2)
    if filters.get("port"):
        clauses.append("(p.source_port = ? OR p.destination_port = ?)")
        values.extend([filters["port"], filters["port"]])
    if filters.get("search"):
        clauses.append("(p.source_ip LIKE ? OR p.destination_ip LIKE ? OR p.reason LIKE ? OR p.matched_rule LIKE ? OR p.attack_type LIKE ?)")
        needle = "%{}%".format(filters["search"])
        values.extend([needle] * 5)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with get_db() as db:
        rows = db.execute(LOG_QUERY + where + " ORDER BY p.id DESC LIMIT 500", values)
        return [dict(row) for row in rows]


def export_logs_csv(rows):
    output = io.StringIO()
    fields = [
        "id", "created_at", "source_ip", "source_port", "destination_ip",
        "destination_port", "protocol", "direction", "packet_size", "decision",
        "matched_rule", "reason", "risk_level", "attack_type",
    ]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()
