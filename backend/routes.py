import ipaddress
import io
import json
from functools import wraps

from flask import jsonify, redirect, request, send_file, send_from_directory, session, url_for
from werkzeug.security import check_password_hash

from backend.logger import export_logs_csv, fetch_logs
from backend.packet_processor import process_packet
from backend.report_generator import generate_summary
from backend.rule_manager import create_rule, delete_rule, import_rules, list_rules, reorder_rule, update_rule
from backend.traffic_generator import make_traffic
from backend.utils import ROOT, get_db, get_settings


SIMULATION_ACTIVE = False
TOPOLOGY_SIMULATION_ACTIVE = False

TOPOLOGY_DEVICE_FIXTURES = [
    {"id": "internet", "name": "Internet", "ip": "Public network", "zone": "Internet", "icon": "☁", "services": ["Public DNS · UDP 53"], "status": "Online", "security_status": "Safe", "mac": "02:00:00:00:00:01"},
    {"id": "attacker", "name": "External attacker", "ip": "45.33.32.156", "zone": "Internet", "icon": "⚠", "services": ["Untrusted source"], "status": "Online", "security_status": "Suspicious", "mac": "02:45:33:32:15:6C"},
    {"id": "externalOffice", "name": "Trusted external office", "ip": "203.0.113.10", "zone": "Internet", "icon": "⌂", "services": ["HTTPS · TCP 443"], "status": "Online", "security_status": "Safe", "mac": "02:20:30:11:30:10"},
    {"id": "publicDns", "name": "Public DNS", "ip": "8.8.8.8", "zone": "Internet", "icon": "◇", "services": ["DNS · UDP 53"], "status": "Online", "security_status": "Safe", "mac": "02:08:08:08:00:08"},
    {"id": "isp-router", "name": "ISP Router", "ip": "203.0.113.1", "zone": "Internet", "icon": "↔", "services": ["Routing · NAT"], "status": "Online", "security_status": "Safe", "mac": "02:20:30:11:30:01"},
    {"id": "firewall", "name": "Firewall Gateway", "ip": "192.168.1.1", "zone": "Firewall", "icon": "◈", "services": ["WAN · LAN · DMZ", "Stateful packet filtering"], "status": "Online", "security_status": "Safe", "mac": "02:FA:11:00:00:01"},
    {"id": "dmz-switch", "name": "DMZ Switch", "ip": "192.168.1.2", "zone": "DMZ", "icon": "▦", "services": ["VLAN 10"], "status": "Online", "security_status": "Safe", "mac": "02:D0:00:00:00:10"},
    {"id": "web-server", "name": "Public Web Server", "ip": "192.168.1.10", "zone": "DMZ", "icon": "▤", "services": ["HTTP · TCP 80", "HTTPS · TCP 443"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:10"},
    {"id": "mail-server", "name": "Mail Server", "ip": "192.168.1.15", "zone": "DMZ", "icon": "▤", "services": ["SMTP · TCP 25", "Submission · TCP 587"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:15"},
    {"id": "reverse-proxy", "name": "Reverse Proxy", "ip": "192.168.1.18", "zone": "DMZ", "icon": "▤", "services": ["HTTPS · TCP 443"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:18"},
    {"id": "core-switch", "name": "Core Switch", "ip": "192.168.1.3", "zone": "LAN", "icon": "▦", "services": ["VLAN 10 · VLAN 20"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:03"},
    {"id": "database-server", "name": "Database Server", "ip": "192.168.1.20", "zone": "LAN", "icon": "▤", "services": ["MySQL · TCP 3306"], "status": "Online", "security_status": "Safe", "last_alert": "External SSH access attempt blocked", "mac": "02:19:20:01:00:20"},
    {"id": "file-server", "name": "File Server", "ip": "192.168.1.30", "zone": "LAN", "icon": "▤", "services": ["SMB · TCP 445"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:30"},
    {"id": "admin-pc", "name": "Admin PC", "ip": "192.168.1.50", "zone": "LAN", "icon": "▣", "services": ["HTTPS · TCP 443", "DNS · UDP 53"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:50"},
    {"id": "student-pc-1", "name": "Student PC 1", "ip": "192.168.1.60", "zone": "LAN", "icon": "▣", "services": ["HTTP · TCP 80", "DNS · UDP 53"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:60"},
    {"id": "student-pc-2", "name": "Student PC 2", "ip": "192.168.1.61", "zone": "LAN", "icon": "▣", "services": ["HTTP · TCP 80", "DNS · UDP 53"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:61"},
    {"id": "printer", "name": "Network Printer", "ip": "192.168.1.70", "zone": "LAN", "icon": "▧", "services": ["IPP · TCP 631"], "status": "Online", "security_status": "Safe", "mac": "02:19:20:01:00:70"},
]

TOPOLOGY_CONNECTION_FIXTURES = [
    {"source": "internet", "target": "isp-router", "type": "untrusted"},
    {"source": "isp-router", "target": "firewall", "type": "wan"},
    {"source": "firewall", "target": "dmz-switch", "type": "dmz"},
    {"source": "dmz-switch", "target": "web-server", "type": "dmz"},
    {"source": "dmz-switch", "target": "mail-server", "type": "dmz"},
    {"source": "dmz-switch", "target": "reverse-proxy", "type": "dmz"},
    {"source": "firewall", "target": "core-switch", "type": "lan"},
    *[
        {"source": "core-switch", "target": device_id, "type": "lan"}
        for device_id in ("database-server", "file-server", "admin-pc", "student-pc-1", "student-pc-2", "printer")
    ],
]

TOPOLOGY_DEMO_PACKETS = [
    {"id": "demo-1", "source_ip": "192.168.1.60", "destination_ip": "192.168.1.10", "protocol": "TCP", "source_port": 52014, "destination_port": 80, "decision": "ALLOWED", "matched_rule": "Allow student HTTP to public web", "risk_level": "LOW", "created_at": "DEMO", "is_demo": True},
    {"id": "demo-2", "source_ip": "45.33.32.156", "destination_ip": "192.168.1.20", "protocol": "TCP", "source_port": 48122, "destination_port": 3306, "decision": "BLOCKED", "matched_rule": "Block external database access", "risk_level": "HIGH", "created_at": "DEMO", "is_demo": True},
    {"id": "demo-3", "source_ip": "192.168.1.50", "destination_ip": "8.8.8.8", "protocol": "UDP", "source_port": 53000, "destination_port": 53, "decision": "ALLOWED", "matched_rule": "Allow admin DNS", "risk_level": "LOW", "created_at": "DEMO", "is_demo": True},
]


def response(data=None, message="OK", status=200):
    return jsonify({"status": "success" if status < 400 else "error", "message": message, "data": data}), status


def authenticated(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return response(message="Authentication required.", status=401)
        return function(*args, **kwargs)
    return wrapped


def register_routes(app):
    @app.get("/")
    def home():
        return redirect(url_for("page", page="dashboard.html" if session.get("user_id") else "login.html"))

    @app.get("/<path:page>")
    def page(page):
        allowed = {"index.html", "login.html", "dashboard.html", "rules.html", "simulator.html", "topology.html", "logs.html", "settings.html"}
        if page not in allowed:
            return "Not found", 404
        if page != "login.html" and not session.get("user_id"):
            return redirect(url_for("page", page="login.html"))
        if page == "login.html" and session.get("user_id"):
            return redirect(url_for("page", page="dashboard.html"))
        return send_from_directory(ROOT / "frontend", page)

    @app.post("/api/login")
    def login():
        data = request.get_json(silent=True) or {}
        username, password = str(data.get("username", "")), str(data.get("password", ""))
        with get_db() as db:
            user = db.execute("SELECT id, username, password_hash FROM users WHERE username = ?", (username,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            return response(message="Invalid username or password.", status=401)
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return response({"username": user["username"]}, "Signed in.")

    @app.post("/api/logout")
    def logout():
        session.clear()
        return response(message="Signed out.")

    @app.get("/api/dashboard-stats")
    @authenticated
    def dashboard_stats():
        with get_db() as db:
            totals = db.execute(
                """SELECT COUNT(*) total,
                SUM(CASE WHEN decision='ALLOWED' THEN 1 ELSE 0 END) allowed,
                SUM(CASE WHEN decision='BLOCKED' THEN 1 ELSE 0 END) blocked,
                SUM(CASE WHEN risk_level IN ('HIGH','CRITICAL') THEN 1 ELSE 0 END) attacks
                FROM packets"""
            ).fetchone()
            rules = db.execute("SELECT COUNT(*) FROM firewall_rules WHERE enabled = 1").fetchone()[0]
            blocked_ips = db.execute(
                "SELECT COUNT(DISTINCT source_ip) FROM packets WHERE decision = 'BLOCKED'"
            ).fetchone()[0]
            protocols = db.execute("SELECT protocol, COUNT(*) total FROM packets GROUP BY protocol").fetchall()
            series = db.execute(
                """SELECT strftime('%H:%M', created_at) label, COUNT(*) total
                FROM packets WHERE created_at >= datetime('now', '-24 hours')
                GROUP BY strftime('%Y-%m-%d %H:%M', created_at) ORDER BY MIN(created_at)"""
            ).fetchall()
            top = db.execute(
                """SELECT source_ip, COUNT(*) total FROM packets WHERE decision='BLOCKED'
                GROUP BY source_ip ORDER BY total DESC LIMIT 5"""
            ).fetchall()
            alerts = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 5").fetchall()
            settings = get_settings(db)
        return response({
            "total_packets": totals["total"] or 0, "allowed": totals["allowed"] or 0,
            "blocked": totals["blocked"] or 0, "active_rules": rules,
            "detected_attacks": totals["attacks"] or 0, "blocked_ips": blocked_ips,
            "firewall_status": "ACTIVE" if settings["firewall_enabled"] == "true" else "INACTIVE",
            "protocols": {row["protocol"]: row["total"] for row in protocols},
            "timeline": [dict(row) for row in series], "top_blocked": [dict(row) for row in top],
            "alerts": [dict(row) for row in alerts],
        })

    @app.get("/api/rules")
    @authenticated
    def rules_get():
        return response(list_rules())

    @app.post("/api/rules")
    @authenticated
    def rules_post():
        try:
            return response(create_rule(request.get_json(silent=True)), "Rule created.", 201)
        except (ValueError, TypeError) as exc:
            return response(message=str(exc), status=400)

    @app.put("/api/rules/<int:rule_id>")
    @authenticated
    def rules_put(rule_id):
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return response(message="Rule update must be a JSON object.", status=400)
        if "move" in data:
            try:
                exists = reorder_rule(rule_id, data["move"])
            except ValueError as exc:
                return response(message=str(exc), status=400)
            return response(message="Rule order updated." if exists else "Rule not found.", status=200 if exists else 404)
        try:
            updated = update_rule(rule_id, data)
            return response(updated, "Rule updated.") if updated else response(message="Rule not found.", status=404)
        except (ValueError, TypeError) as exc:
            return response(message=str(exc), status=400)

    @app.delete("/api/rules/<int:rule_id>")
    @authenticated
    def rules_delete(rule_id):
        return response(message="Rule deleted.") if delete_rule(rule_id) else response(message="Rule not found.", status=404)

    @app.post("/api/rules/import")
    @authenticated
    def rules_import():
        try:
            data = request.get_json(silent=True)
            count = import_rules(data.get("rules") if isinstance(data, dict) else data)
            return response({"imported": count}, "Rules imported.")
        except (ValueError, TypeError, KeyError) as exc:
            return response(message=str(exc), status=400)

    @app.get("/api/export/rules")
    @authenticated
    def rules_export():
        rules = list_rules()
        return send_file(io.BytesIO(json.dumps(rules, indent=2).encode()), mimetype="application/json", as_attachment=True, download_name="firewall-rules.json")

    @app.post("/api/packet/check")
    @authenticated
    def packet_check():
        try:
            return response(process_packet(request.get_json(force=True)), "Packet processed.")
        except (ValueError, TypeError) as exc:
            return response(message=str(exc), status=400)

    @app.post("/api/traffic/start")
    @authenticated
    def traffic_start():
        global SIMULATION_ACTIVE
        SIMULATION_ACTIVE = True
        return response({"active": SIMULATION_ACTIVE}, "Traffic simulation started.")

    @app.post("/api/traffic/stop")
    @authenticated
    def traffic_stop():
        global SIMULATION_ACTIVE
        SIMULATION_ACTIVE = False
        return response({"active": SIMULATION_ACTIVE}, "Traffic simulation stopped.")

    @app.post("/api/traffic/generate")
    @authenticated
    def traffic_generate():
        data = request.get_json(silent=True) or {}
        try:
            result = process_packet(make_traffic(data.get("mode", "random")))
            return response(result, "Generated packet processed.")
        except ValueError as exc:
            return response(message=str(exc), status=400)

    @app.get("/api/logs")
    @authenticated
    def logs_get():
        return response(fetch_logs(request.args))

    @app.delete("/api/logs")
    @authenticated
    def logs_delete():
        with get_db() as db:
            db.execute("DELETE FROM alerts")
            db.execute("DELETE FROM logs")
            db.execute("DELETE FROM packets")
        return response(message="Packet logs and alerts cleared.")

    @app.get("/api/export/logs")
    @authenticated
    def logs_export():
        content = export_logs_csv(fetch_logs(request.args))
        return send_file(io.BytesIO(content.encode("utf-8-sig")), mimetype="text/csv", as_attachment=True, download_name="firewall-logs.csv")

    @app.get("/api/export/report")
    @authenticated
    def report_export():
        content = generate_summary()
        return send_file(io.BytesIO(content.encode()), mimetype="text/plain", as_attachment=True, download_name="security-summary.txt")

    @app.get("/api/alerts")
    @authenticated
    def alerts_get():
        with get_db() as db:
            rows = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 200").fetchall()
        return response([dict(row) for row in rows])

    @app.get("/api/settings")
    @authenticated
    def settings_get():
        with get_db() as db:
            settings = get_settings(db)
            blacklist = [dict(row) for row in db.execute("SELECT * FROM blacklisted_ips")]
            whitelist = [dict(row) for row in db.execute("SELECT * FROM whitelisted_ips")]
        return response({"settings": settings, "blacklist": blacklist, "whitelist": whitelist})

    @app.put("/api/settings")
    @authenticated
    def settings_put():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return response(message="Settings must be a JSON object.", status=400)
        accepted = {"firewall_enabled", "default_policy", "logging_enabled", "alert_threshold", "port_scan_threshold", "ping_flood_threshold", "simulation_speed"}
        values = data.get("settings", {})
        try:
            if not isinstance(values, dict):
                raise ValueError("Settings values must be a JSON object.")
            if "default_policy" in values and str(values["default_policy"]).upper() not in ("ALLOW", "BLOCK"):
                raise ValueError("Default policy must be ALLOW or BLOCK.")
            if "alert_threshold" in values and str(values["alert_threshold"]).upper() not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                raise ValueError("Alert threshold must be LOW, MEDIUM, HIGH, or CRITICAL.")
            if "simulation_speed" in values and str(values["simulation_speed"]).upper() not in ("LOW", "MEDIUM", "HIGH", "ATTACK"):
                raise ValueError("Simulation speed must be LOW, MEDIUM, HIGH, or ATTACK.")
            for key in ("firewall_enabled", "logging_enabled"):
                if key in values and not isinstance(values[key], bool):
                    raise ValueError("{} must be true or false.".format(key.replace("_", " ")))
            for key in ("port_scan_threshold", "ping_flood_threshold"):
                if key in values and not 1 <= int(values[key]) <= 10000:
                    raise ValueError("{} must be from 1 to 10000.".format(key.replace("_", " ")))
            with get_db() as db:
                db.executemany(
                    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [
                        (
                            key,
                            str(value).lower() if isinstance(value, bool)
                            else str(value).upper() if key in ("default_policy", "alert_threshold", "simulation_speed")
                            else str(value),
                        )
                        for key, value in values.items() if key in accepted
                    ],
                )
                for list_name, table in (("blacklist", "blacklisted_ips"), ("whitelist", "whitelisted_ips")):
                    if list_name in data:
                        if not isinstance(data[list_name], list):
                            raise ValueError("{} must be a list of IP addresses.".format(list_name))
                        db.execute("DELETE FROM {}".format(table))
                        for item in data[list_name]:
                            ip = str(item["ip"]).strip()
                            ipaddress.ip_address(ip)
                            db.execute("INSERT OR REPLACE INTO {} (ip, note) VALUES (?, ?)".format(table), (ip, str(item.get("note", ""))[:200]))
            return response(message="Settings saved.")
        except (ValueError, TypeError, KeyError) as exc:
            return response(message=str(exc), status=400)

    @app.get("/api/topology/devices")
    @authenticated
    def topology_devices():
        devices = [dict(device, recent_traffic=[], allowed_connections=0, blocked_connections=0) for device in TOPOLOGY_DEVICE_FIXTURES]
        with get_db() as db:
            for device in devices:
                if device["ip"] in ("Public network",):
                    continue
                rows = [dict(row) for row in db.execute(
                    """SELECT decision, protocol, source_port, destination_port, direction,
                    source_ip, destination_ip, created_at FROM packets
                    WHERE source_ip=? OR destination_ip=? ORDER BY id DESC LIMIT 5""",
                    (device["ip"], device["ip"]),
                )]
                device["recent_traffic"] = rows
                device["allowed_connections"] = db.execute(
                    "SELECT COUNT(*) FROM packets WHERE decision='ALLOWED' AND (source_ip=? OR destination_ip=?)",
                    (device["ip"], device["ip"]),
                ).fetchone()[0]
                device["blocked_connections"] = db.execute(
                    "SELECT COUNT(*) FROM packets WHERE decision='BLOCKED' AND (source_ip=? OR destination_ip=?)",
                    (device["ip"], device["ip"]),
                ).fetchone()[0]
                if device["ip"] != "Public network" and not rows and device["id"] in ("database-server", "web-server", "admin-pc", "student-pc-1"):
                    device["recent_traffic"] = [
                        dict(packet, is_demo=True, direction="INBOUND" if packet["source_ip"] == "45.33.32.156" else "OUTBOUND")
                        for packet in TOPOLOGY_DEMO_PACKETS
                        if device["ip"] in (packet["source_ip"], packet["destination_ip"])
                    ][:5]
                if device["id"] == "database-server" and not device["blocked_connections"]:
                    device["blocked_connections"] = 8
                if device["id"] == "database-server" and not device["allowed_connections"]:
                    device["allowed_connections"] = 24
                if device["zone"] != "Internet" and device["blocked_connections"]:
                    device["security_status"] = "Blocked"
                alert = db.execute(
                    """SELECT a.title FROM alerts a
                    LEFT JOIN packets p ON p.id=a.packet_id
                    WHERE p.source_ip=? OR p.destination_ip=? ORDER BY a.id DESC LIMIT 1""",
                    (device["ip"], device["ip"]),
                ).fetchone()
                if alert:
                    device["last_alert"] = alert["title"]
        return response(devices)

    @app.get("/api/topology/connections")
    @authenticated
    def topology_connections():
        return response(TOPOLOGY_CONNECTION_FIXTURES)

    @app.get("/api/topology/live-packets")
    @authenticated
    def topology_live_packets():
        with get_db() as db:
            packets = [dict(row) for row in db.execute(
                """SELECT id, source_ip, destination_ip, protocol, source_port, destination_port,
                decision, matched_rule, risk_level, attack_type, created_at
                FROM packets ORDER BY id DESC LIMIT 30"""
            )]
        if not packets:
            return response(TOPOLOGY_DEMO_PACKETS)
        return response(packets)

    @app.post("/api/topology/start")
    @authenticated
    def topology_start():
        global TOPOLOGY_SIMULATION_ACTIVE
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return response(message="Simulation settings must be a JSON object.", status=400)
        intensity = str(data.get("intensity", "MEDIUM")).upper()
        if intensity not in ("LOW", "MEDIUM", "HIGH", "ATTACK"):
            return response(message="Intensity must be LOW, MEDIUM, HIGH, or ATTACK.", status=400)
        if "attack_simulation" in data and not isinstance(data["attack_simulation"], bool):
            return response(message="Attack simulation must be true or false.", status=400)
        TOPOLOGY_SIMULATION_ACTIVE = True
        return response({"active": True, "intensity": intensity, "attack_simulation": data.get("attack_simulation", intensity == "ATTACK")}, "Topology simulation started.")

    @app.post("/api/topology/pause")
    @authenticated
    def topology_pause():
        global TOPOLOGY_SIMULATION_ACTIVE
        TOPOLOGY_SIMULATION_ACTIVE = False
        return response({"active": False}, "Topology simulation paused.")

    @app.post("/api/topology/reset")
    @authenticated
    def topology_reset():
        global TOPOLOGY_SIMULATION_ACTIVE
        TOPOLOGY_SIMULATION_ACTIVE = False
        return response({"active": False}, "Topology simulation reset. Packet history was preserved.")

    @app.get("/api/topology/alerts")
    @authenticated
    def topology_alerts():
        with get_db() as db:
            alerts = [dict(row) for row in db.execute(
                "SELECT source_ip, title, severity, details, created_at FROM alerts ORDER BY id DESC LIMIT 10"
            )]
        if not alerts:
            alerts = [
                {"source_ip": "45.33.32.156", "title": "External database access blocked", "severity": "HIGH", "details": "TCP 3306 attempt denied by perimeter policy.", "created_at": "DEMO", "is_demo": True},
                {"source_ip": "45.33.32.156", "title": "SSH brute-force attempt detected", "severity": "HIGH", "details": "Repeated TCP 22 connection attempts from untrusted source.", "created_at": "DEMO", "is_demo": True},
            ]
        return response(alerts)

    @app.get("/api/topology/statistics")
    @authenticated
    def topology_statistics():
        global TOPOLOGY_SIMULATION_ACTIVE
        with get_db() as db:
            totals = db.execute(
                """SELECT COUNT(*) AS total,
                SUM(CASE WHEN decision='ALLOWED' THEN 1 ELSE 0 END) AS allowed,
                SUM(CASE WHEN decision='BLOCKED' THEN 1 ELSE 0 END) AS blocked,
                COALESCE(AVG(packet_size), 0) AS average_size
                FROM packets"""
            ).fetchone()
            recent = db.execute(
                """SELECT COUNT(*) AS total, COALESCE(AVG(packet_size), 0) AS average_size
                FROM packets WHERE created_at >= datetime('now', '-1 minute')"""
            ).fetchone()
            rules = db.execute("SELECT COUNT(*) FROM firewall_rules WHERE enabled=1").fetchone()[0]
            settings = get_settings(db)
            protocols = {
                row["protocol"]: row["total"]
                for row in db.execute("SELECT protocol, COUNT(*) AS total FROM packets GROUP BY protocol")
            }
            blocked_sources = [dict(row) for row in db.execute(
                """SELECT source_ip, COUNT(*) AS total FROM packets WHERE decision='BLOCKED'
                GROUP BY source_ip ORDER BY total DESC LIMIT 5"""
            )]
            timeline = [dict(row) for row in db.execute(
                """SELECT COALESCE(attack_type, decision || ' packet inspected') AS title,
                decision, risk_level AS severity, created_at AS time
                FROM packets ORDER BY id DESC LIMIT 6"""
            )]
        if not protocols:
            protocols = {"TCP": 2, "UDP": 1, "ICMP": 0}
        if not blocked_sources:
            blocked_sources = [{"source_ip": "45.33.32.156", "total": 12}]
        return response({
            "total": totals["total"] or 0,
            "allowed": totals["allowed"] or 0,
            "blocked": totals["blocked"] or 0,
            "active_rules": rules,
            "firewall_status": "ACTIVE" if settings["firewall_enabled"].lower() == "true" else "INACTIVE",
            "throughput_mbps": (recent["total"] * recent["average_size"] * 8 / 60 / 1000000) if recent["total"] else 0,
            "protocols": protocols,
            "blocked_sources": blocked_sources,
            "timeline": timeline,
            "simulation_active": TOPOLOGY_SIMULATION_ACTIVE,
            "demo_mode": totals["total"] == 0,
        })
