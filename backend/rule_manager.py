import ipaddress
from datetime import time

from backend.utils import get_db


RULE_FIELDS = {
    "name", "description", "action", "source_ip", "destination_ip", "protocol",
    "source_port", "destination_port", "direction", "priority", "enabled",
    "start_time", "end_time",
}


def validate_rule(data):
    if not isinstance(data, dict):
        raise ValueError("Rule data must be a JSON object.")
    required = ("name", "action", "source_ip", "destination_ip", "protocol", "direction")
    if any(not str(data.get(field, "")).strip() for field in required):
        raise ValueError("Name, action, source, destination, protocol, and direction are required.")
    if str(data["action"]).upper() not in ("ALLOW", "BLOCK"):
        raise ValueError("Action must be ALLOW or BLOCK.")
    if str(data["protocol"]).upper() not in ("TCP", "UDP", "ICMP", "ANY"):
        raise ValueError("Protocol must be TCP, UDP, ICMP, or ANY.")
    if str(data["direction"]).upper() not in ("INBOUND", "OUTBOUND", "BOTH"):
        raise ValueError("Direction must be INBOUND, OUTBOUND, or BOTH.")
    try:
        priority = int(data["priority"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("Priority must be a positive whole number.") from exc
    if priority < 1:
        raise ValueError("Priority must be a positive whole number.")
    if "enabled" in data and str(data["enabled"]).lower() not in ("0", "1", "true", "false"):
        raise ValueError("Enabled must be true or false.")
    for field in ("source_ip", "destination_ip"):
        value = str(data[field]).strip()
        if value.upper() != "ANY":
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise ValueError("{} must be a valid IP, CIDR, or ANY.".format(field.replace("_", " "))) from exc
    for field in ("source_port", "destination_port"):
        value = str(data.get(field, "ANY")).strip().upper()
        if value != "ANY":
            ports = value.split(",")
            if any(not part.isdigit() or not 1 <= int(part) <= 65535 for part in ports):
                raise ValueError("{} must be ANY or comma-separated ports from 1 to 65535.".format(field.replace("_", " ")))
    for field in ("start_time", "end_time"):
        if data.get(field):
            try:
                time.fromisoformat(data[field])
            except (ValueError, TypeError) as exc:
                raise ValueError("{} must be a valid time.".format(field.replace("_", " "))) from exc


def list_rules():
    with get_db() as db:
        return [dict(row) for row in db.execute("SELECT * FROM firewall_rules ORDER BY priority, id")]


def create_rule(data):
    validate_rule(data)
    data = normalize_rule(data)
    fields = [field for field in RULE_FIELDS if field in data]
    fields = sorted(fields)
    values = [data[field] for field in fields]
    with get_db() as db:
        cursor = db.execute(
            "INSERT INTO firewall_rules ({}) VALUES ({})".format(
                ", ".join(fields), ", ".join("?" for _ in fields)
            ),
            values,
        )
        row = db.execute("SELECT * FROM firewall_rules WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


def update_rule(rule_id, data):
    validate_rule(data)
    data = normalize_rule(data)
    fields = sorted(field for field in RULE_FIELDS if field in data)
    if not fields:
        raise ValueError("No editable rule fields were provided.")
    with get_db() as db:
        cursor = db.execute(
            "UPDATE firewall_rules SET {} WHERE id = ?".format(
                ", ".join("{} = ?".format(field) for field in fields)
            ),
            [data[field] for field in fields] + [rule_id],
        )
        if cursor.rowcount == 0:
            return None
        return dict(db.execute("SELECT * FROM firewall_rules WHERE id = ?", (rule_id,)).fetchone())


def delete_rule(rule_id):
    with get_db() as db:
        cursor = db.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))
        return cursor.rowcount > 0


def reorder_rule(rule_id, direction):
    if direction not in ("up", "down"):
        raise ValueError("Direction must be up or down.")
    with get_db() as db:
        rows = list(db.execute("SELECT id, priority FROM firewall_rules ORDER BY priority, id"))
        index = next((i for i, row in enumerate(rows) if row["id"] == rule_id), None)
        if index is None:
            return False
        other_index = index - 1 if direction == "up" else index + 1
        if other_index < 0 or other_index >= len(rows):
            return True
        rows[index], rows[other_index] = rows[other_index], rows[index]
        for position, row in enumerate(rows, start=1):
            db.execute("UPDATE firewall_rules SET priority = ? WHERE id = ?", (position * 10, row["id"]))
        return True


def import_rules(items):
    if not isinstance(items, list):
        raise ValueError("Import data must be a JSON array of rules.")
    for item in items:
        validate_rule(item)
    with get_db() as db:
        for item in items:
            item = normalize_rule(item)
            fields = sorted(field for field in RULE_FIELDS if field in item and field != "hit_count")
            db.execute(
                "INSERT INTO firewall_rules ({}) VALUES ({})".format(
                    ", ".join(fields), ", ".join("?" for _ in fields)
                ),
                [item[field] for field in fields],
            )
    return len(items)


def normalize_rule(data):
    normalized = dict(data)
    for field in ("action", "protocol", "direction", "source_port", "destination_port"):
        if field in normalized and normalized[field] is not None:
            normalized[field] = str(normalized[field]).strip().upper()
    for field in ("source_ip", "destination_ip"):
        if field in normalized:
            normalized[field] = str(normalized[field]).strip()
    if "priority" in normalized:
        normalized["priority"] = int(normalized["priority"])
    if "enabled" in normalized:
        normalized["enabled"] = int(str(normalized["enabled"]).lower() in ("1", "true"))
    for field in ("start_time", "end_time"):
        if normalized.get(field) == "":
            normalized[field] = None
    return normalized
