import ipaddress
from datetime import datetime, time as datetime_time

from backend.utils import get_db, get_settings


def _ip_matches(value, address):
    if value.upper() == "ANY":
        return True
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False


def _port_matches(rule_value, packet_value):
    if str(rule_value).upper() == "ANY":
        return True
    return packet_value is not None and str(packet_value) in str(rule_value).split(",")


def _time_matches(rule, now):
    start, end = rule["start_time"], rule["end_time"]
    if not start and not end:
        return True
    current = now.time()
    start_time = datetime_time.fromisoformat(start) if start else datetime_time.min
    end_time = datetime_time.fromisoformat(end) if end else datetime_time.max
    return start_time <= current <= end_time if start_time <= end_time else current >= start_time or current <= end_time


def evaluate(packet):
    with get_db() as db:
        settings = get_settings(db)
        if settings["firewall_enabled"].lower() != "true":
            return ("ALLOWED", None, "Firewall is inactive; packet passed without rule evaluation.", "MEDIUM")

        rules = db.execute(
            "SELECT * FROM firewall_rules WHERE enabled = 1 ORDER BY priority, id"
        ).fetchall()
        now = datetime.now()
        for rule in rules:
            if not _ip_matches(rule["source_ip"], packet["source_ip"]):
                continue
            if not _ip_matches(rule["destination_ip"], packet["destination_ip"]):
                continue
            if rule["protocol"] != "ANY" and rule["protocol"] != packet["protocol"]:
                continue
            if not _port_matches(rule["source_port"], packet.get("source_port")):
                continue
            if not _port_matches(rule["destination_port"], packet.get("destination_port")):
                continue
            if rule["direction"] != "BOTH" and rule["direction"] != packet["direction"]:
                continue
            if not _time_matches(rule, now):
                continue
            db.execute("UPDATE firewall_rules SET hit_count = hit_count + 1 WHERE id = ?", (rule["id"],))
            return rule["action"], dict(rule), "Matched rule: {}".format(rule["name"]), "LOW"
        decision = settings["default_policy"].upper()
        return decision, None, "No enabled rule matched; default policy is {}.".format(decision), "MEDIUM"
