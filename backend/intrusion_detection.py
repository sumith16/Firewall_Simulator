import re
import time
from collections import defaultdict, deque

from backend.utils import get_db, get_settings


_attempts = defaultdict(deque)
_ports = defaultdict(lambda: (deque(), set()))
_icmp = defaultdict(deque)
SUSPICIOUS = ("DROP TABLE", "SELECT * FROM", "<script", "../", "admin", "password")


def inspect_packet(packet):
    now = time.time()
    source = packet["source_ip"]
    alerts = []
    risk, attack = "LOW", None

    with get_db() as db:
        settings = get_settings(db)
        blacklisted = db.execute("SELECT 1 FROM blacklisted_ips WHERE ip = ?", (source,)).fetchone()
        whitelisted = db.execute("SELECT 1 FROM whitelisted_ips WHERE ip = ?", (source,)).fetchone()

    if blacklisted:
        return "CRITICAL", "Blacklisted source", ["Traffic received from a blacklisted IP."]
    if whitelisted:
        return "LOW", None, []

    attempt_window = _attempts[source]
    attempt_window.append(now)
    while attempt_window and now - attempt_window[0] > 30:
        attempt_window.popleft()

    port_window, seen_ports = _ports[source]
    port_window.append((now, packet.get("destination_port")))
    while port_window and now - port_window[0][0] > 30:
        port_window.popleft()
    seen_ports.clear()
    seen_ports.update(port for _, port in port_window)

    if packet["protocol"] == "ICMP":
        _icmp[source].append(now)
        while _icmp[source] and now - _icmp[source][0] > 10:
            _icmp[source].popleft()

    try:
        with get_db() as db:
            settings = get_settings(db)
        if len(seen_ports) >= int(settings["port_scan_threshold"]):
            risk, attack = "HIGH", "Port scan"
            alerts.append("Source contacted multiple destination ports in a short period.")
        elif packet["protocol"] == "ICMP" and len(_icmp[source]) >= int(settings["ping_flood_threshold"]):
            risk, attack = "HIGH", "ICMP flood"
            alerts.append("High rate of ICMP packets detected.")
        elif len(attempt_window) >= 10:
            risk, attack = "HIGH", "Repeated connection attempts"
            alerts.append("Repeated connections from the same source were detected.")
    except (ValueError, KeyError) as exc:
        raise RuntimeError("Invalid IDS threshold configuration: {}".format(exc)) from exc

    port = packet.get("destination_port")
    if port in (22, 3389, 3306, 445) and packet["direction"] == "INBOUND":
        risk = "CRITICAL" if port in (3306, 445) else max_risk(risk, "HIGH")
        attack = attack or "Sensitive service access"
        alerts.append("Inbound access attempt to sensitive port {}.".format(port))

    payload = packet.get("payload", "")
    if any(keyword.lower() in payload.lower() for keyword in SUSPICIOUS):
        risk, attack = "CRITICAL", "Suspicious payload"
        alerts.append("Payload contains a suspicious security-testing keyword.")
    return risk, attack, alerts


def max_risk(first, second):
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    return first if order[first] >= order[second] else second
