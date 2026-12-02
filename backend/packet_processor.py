from backend.firewall_engine import evaluate
from backend.intrusion_detection import inspect_packet
from backend.utils import get_db, get_settings


def process_packet(data):
    packet = normalize_packet(data)
    risk, attack_type, findings = inspect_packet(packet)
    decision, matched_rule, reason, rule_risk = evaluate(packet)
    with get_db() as db:
        firewall_active = get_settings(db)["firewall_enabled"].lower() == "true"
    if firewall_active and risk in ("HIGH", "CRITICAL") and decision == "ALLOWED":
        decision = "BLOCKED"
        reason = "Blocked by intrusion detection: " + (attack_type or "suspicious traffic")
    elif decision == "BLOCK":
        decision = "BLOCKED"
    else:
        decision = "ALLOWED"

    if findings:
        reason = "{} {}".format(reason, " ".join(findings))
    alert_data = None
    with get_db() as db:
        settings = get_settings(db)
        final_risk = risk if risk != "LOW" else rule_risk
        cursor = db.execute(
            """INSERT INTO packets
            (source_ip, destination_ip, protocol, source_port, destination_port,
             packet_size, payload, direction, decision, matched_rule, reason, risk_level, attack_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                packet["source_ip"], packet["destination_ip"], packet["protocol"],
                packet["source_port"], packet["destination_port"], packet["packet_size"],
                packet["payload"], packet["direction"], decision,
                matched_rule["name"] if matched_rule else None, reason, final_risk, attack_type,
            ),
        )
        packet_id = cursor.lastrowid
        if settings["logging_enabled"].lower() == "true":
            db.execute("INSERT INTO logs (packet_id) VALUES (?)", (packet_id,))
        risk_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        threshold = settings["alert_threshold"].upper()
        if threshold not in risk_order:
            raise RuntimeError("Invalid alert threshold setting: {}".format(threshold))
        if risk_order[final_risk] >= risk_order[threshold]:
            title = attack_type or "High-risk packet"
            db.execute(
                "INSERT INTO alerts (packet_id, source_ip, title, severity, details) VALUES (?, ?, ?, ?, ?)",
                (packet_id, packet["source_ip"], title, final_risk, reason),
            )
            alert_data = {"title": title, "severity": final_risk, "details": reason}
        row = dict(db.execute("SELECT * FROM packets WHERE id = ?", (packet_id,)).fetchone())

    return {
        "decision": decision,
        "packet": row,
        "matched_rule": matched_rule,
        "rule_priority": matched_rule["priority"] if matched_rule else None,
        "reason": reason,
        "risk_level": row["risk_level"],
        "attack_type": attack_type,
        "alert": alert_data,
    }


def normalize_packet(data):
    import ipaddress

    if not isinstance(data, dict):
        raise ValueError("Packet data must be a JSON object.")
    source = str(data.get("source_ip", "")).strip()
    destination = str(data.get("destination_ip", "")).strip()
    try:
        ipaddress.ip_address(source)
        ipaddress.ip_address(destination)
    except ValueError as exc:
        raise ValueError("Source and destination must be valid IPv4 or IPv6 addresses.") from exc
    protocol = str(data.get("protocol", "")).upper()
    if protocol not in ("TCP", "UDP", "ICMP"):
        raise ValueError("Protocol must be TCP, UDP, or ICMP.")
    direction = str(data.get("direction", "")).upper()
    if direction not in ("INBOUND", "OUTBOUND"):
        raise ValueError("Direction must be INBOUND or OUTBOUND.")

    def parse_port(value, name):
        if value in (None, ""):
            return None
        try:
            port = int(value)
        except (ValueError, TypeError) as exc:
            raise ValueError("{} must be a number from 1 to 65535.".format(name)) from exc
        if not 1 <= port <= 65535:
            raise ValueError("{} must be a number from 1 to 65535.".format(name))
        return port

    size = int(data.get("packet_size", 64))
    if not 1 <= size <= 65535:
        raise ValueError("Packet size must be from 1 to 65535 bytes.")
    return {
        "source_ip": source,
        "destination_ip": destination,
        "protocol": protocol,
        "source_port": parse_port(data.get("source_port"), "Source port"),
        "destination_port": parse_port(data.get("destination_port"), "Destination port"),
        "packet_size": size,
        "payload": str(data.get("payload", ""))[:1000],
        "direction": direction,
    }
