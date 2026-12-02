<div align="center">

# 🛡️ Sentinel — Firewall Simulator & Packet Filtering Lab

**An interactive, locally hosted network security & firewall simulation console built with Flask, SQLite, SVG topology visualization, and Chart.js.**

[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Local%20Persistence-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Tests](https://img.shields.io/badge/Unit%20Tests-6%20Passing-16A34A?style=for-the-badge&logo=checkmarx&logoColor=white)](#testing)
[![Scope](https://img.shields.io/badge/Scope-Educational%20Lab-F59E0B?style=for-the-badge)](#safety--scope)

[Features](#-key-features) • [Architecture](#-architecture--packet-pipeline) • [Quick Start](#-quick-start) • [UI Modules](#-console-modules) • [API Reference](#-api-reference) • [Testing](#-testing)

</div>

---

> [!NOTE]
> **Safety & Educational Scope:** Sentinel is a **local educational firewall simulator** developed as a Computer Network Security (CNS) lab project. It does **not** capture live NIC packets or transmit traffic over external networks—every packet inspection, attack burst, and topology animation runs synthetically inside the local Flask application.

---

## ✨ Key Features

<table>
<tr>
<td width="50%" valign="top">

### 🔥 First-Match Firewall Engine
- **Ordered Policy Evaluation:** Evaluates enabled rules in ascending `(priority, id)` order and halts on first match.
- **Rich Match Criteria:** Supports IPv4/IPv6 single addresses, CIDR subnets (`192.168.1.0/24`), `ANY`, protocols (`TCP`, `UDP`, `ICMP`, `ANY`), comma-separated ports, traffic direction (`INBOUND`, `OUTBOUND`, `BOTH`), and optional time windows.
- **Configurable Default Policy:** Unmatched packets fall back to `BLOCK` (default-deny) or `ALLOW`.
- **Rule Management:** Full CRUD, priority reordering (`up`/`down`), enable/disable toggles, hit counters, and JSON rule import/export.

</td>
<td width="50%" valign="top">

### 🚨 Intrusion Detection (IDS)
- **Blacklist & Whitelist Enforcement:** Instant `CRITICAL` escalation for blacklisted sources; IDS pattern bypass for whitelisted IPs.
- **Sliding-Window Anomaly Detection:**
  - **Port Scan Detection:** Flags sources probing ≥ `port_scan_threshold` distinct ports within 30s.
  - **ICMP Flood Detection:** Flags ≥ `ping_flood_threshold` ICMP packets within 10s.
  - **Brute-Force / Burst:** Flags ≥ 10 connection attempts from one source within 30s.
- **Sensitive Service & Payload Inspection:** Elevates inbound access to ports `22`, `3389`, `3306`, `445` and inspects payloads for suspicious signatures (`DROP TABLE`, `SELECT * FROM`, `<script`, `../`, etc.).

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🌐 Live SVG Network Topology
- **Segmented Enterprise Map:** Interactive 17-node perimeter spanning **Internet**, **Firewall Gateway**, **DMZ** (Web, Mail, Reverse Proxy), and **Trusted LAN** (Database, File Server, Admin/Student PCs, Printer).
- **Animated Packet Flow:** Start, pause, and reset live packet animations across zone links with adjustable traffic intensity (`LOW`, `MEDIUM`, `HIGH`, `ATTACK`).
- **Per-Device Inspection:** Click any node to view IP/MAC, services, security status, allowed/blocked counts, and recent traffic.

</td>
<td width="50%" valign="top">

### 📊 Telemetry, Logs & Reporting
- **Overview Dashboard:** Real-time KPI cards and Chart.js visualizations (decisions doughnut, protocol distribution, 24h packet timeline, top blocked sources).
- **Searchable Audit Trail:** Filter the latest 500 inspected packets by decision, protocol, risk level, IP, port, or keyword.
- **One-Click Exports:** Download rules as **JSON**, packet logs as **CSV**, and a formatted **Security Summary Report** (`.txt`).
- **Session Authentication:** Werkzeug password hashing (`admin` / `admin123`) with HTTP-only `Lax` session cookies.

</td>
</tr>
</table>

---

## 🧠 Architecture & Packet Pipeline

Every packet submitted via the **Packet Simulator**, **Live Traffic Generator**, or **Topology View** flows through `process_packet()` in [`backend/packet_processor.py`](backend/packet_processor.py):

```mermaid
flowchart LR
    A["Synthetic Packet<br/>(JSON Input)"] --> B["normalize_packet()<br/>Validate IP, Protocol,<br/>Ports, Direction, Size"]
    B --> C["inspect_packet()<br/>IDS: Trust Lists, Sliding<br/>Windows, Sensitive Ports,<br/>Payload Signatures"]
    C --> D["evaluate()<br/>First-Match Rule Engine<br/>ORDER BY priority, id"]
    D --> E{"Firewall Active &<br/>IDS Risk HIGH/CRITICAL<br/>on ALLOWED?"}
    E -- Yes --> F["Override → BLOCKED<br/>(IDS Escalation)"]
    E -- No --> G["Keep Rule / Default<br/>Policy Decision"]
    F --> H[("SQLite<br/>packets • logs • alerts")]
    G --> H
```

---

## 📁 Project Structure

```text
firewall_simulator/
├── app.py                        # Flask application factory & local server entry point
├── requirements.txt              # Python dependencies (Flask >= 3.0, < 4.0)
├── backend/
│   ├── firewall_engine.py        # First-match CIDR, port, protocol, direction & time evaluator
│   ├── intrusion_detection.py    # Sliding-window IDS (port scan, ICMP flood, payload checks)
│   ├── packet_processor.py       # Validation, IDS + rule orchestration, DB logging & alerting
│   ├── rule_manager.py           # Rule validation, CRUD, priority reordering & JSON import
│   ├── traffic_generator.py      # Synthetic normal, attack & random traffic scenarios
│   ├── logger.py                 # Filtered audit log queries & CSV export
│   ├── report_generator.py       # Plain-text security summary generator
│   ├── routes.py                 # Page serving & REST API endpoints (/api/*)
│   └── utils.py                  # SQLite connection helper, schema init & sample rule seeding
├── database/
│   └── schema.sql                # SQLite schema (users, rules, packets, logs, alerts, lists, settings)
├── frontend/
│   ├── login.html                # Sign-in portal
│   ├── dashboard.html            # Overview KPIs, Chart.js analytics & recent alerts
│   ├── topology.html             # Interactive enterprise SVG network topology
│   ├── rules.html                # Policy table, rule editor modal & JSON import/export
│   ├── simulator.html          # Custom packet builder, presets & live traffic generator
│   ├── logs.html                 # Searchable packet audit log, IDS alerts & CSV/report export
│   ├── settings.html             # Policy, IDS thresholds & IP blacklist/whitelist settings
│   ├── css/                      # style.css, topology.css
│   └── js/                       # main.js, charts.js, dashboard.js, topology.js, rules.js, simulator.js, logs.js, settings.js
└── tests/
    └── test_firewall.py          # Focused unit & integration test suite
```

---

## 🚀 Quick Start

### Prerequisites
- **Python 3.9+** and `pip`
- A modern web browser (Chrome, Edge, Firefox)

### Installation & Launch

<details open>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
git clone https://github.com/sumith16/Firewall_Simulator.git
cd Firewall_Simulator
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
py app.py
```

</details>

<details>
<summary><b>macOS / Linux (Bash)</b></summary>

```bash
git clone https://github.com/sumith16/Firewall_Simulator.git
cd Firewall_Simulator
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

</details>

Once running, open **[http://127.0.0.1:5000](http://127.0.0.1:5000)** in your browser.

> **Auto-Initialization:** On first startup, `initialize_database()` automatically applies [`database/schema.sql`](database/schema.sql), creates `database/firewall.db`, inserts default settings, creates the demo admin user, and seeds 7 sample firewall rules.

### Default Demo Credentials

| Field | Value | Notes |
|---|---|---|
| **Username** | `admin` | Seeded automatically on first startup |
| **Password** | `admin123` | Stored as a Werkzeug password hash (never plaintext) |

### Optional Environment Variables

| Variable | Purpose | Default |
|---|---|---|
| `FIREWALL_SECRET_KEY` | Persistent Flask session signing key | Random 32-byte key per process |
| `FIREWALL_DB_PATH` | Custom file path for the SQLite database | `database/firewall.db` |
| `PORT` | Local HTTP port | `5000` |

> [!TIP]
> All core logic, rule evaluation, SQLite storage, and the Topology view work completely offline. Only Chart.js on the Overview dashboard loads from a public CDN (`cdn.jsdelivr.net`).

---

## 🖥️ Console Modules

| Page | Route | Capabilities |
|---|---|---|
| **Overview** | `/dashboard.html` | Total/allowed/blocked/attack KPIs, 4 Chart.js graphs, recent IDS alerts |
| **Topology** | `/topology.html` | 17-device SVG perimeter map, live animated packets, device detail drawer |
| **Firewall Rules** | `/rules.html` | Create/edit/delete/reorder rules, search & filter, JSON import & export |
| **Packet Simulator** | `/simulator.html` | 10 preset scenarios (HTTP, HTTPS, SSH, Port Scan, SQLi, Ping Flood, DNS, SMB, DB) + live traffic generator |
| **Event Logs** | `/logs.html` | Multi-filter log viewer (decision, protocol, risk, IP, port), IDS alert table, CSV & summary report export |
| **Settings** | `/settings.html` | Firewall on/off toggle, default policy (`ALLOW`/`BLOCK`), IDS thresholds, IP blacklist & whitelist |

---

## 📜 Seeded Firewall Rules & Test Scenarios

On initial startup, Sentinel seeds the following ordered rules (evaluated top-to-bottom; unmatched packets default to `BLOCK`):

| Priority | Rule Name | Action | Source → Destination | Protocol / Port | Direction |
|---:|---|---|---|---|---|
| `10` | **Trusted office web access** | `ALLOW` | `203.0.113.10` → `192.168.1.10` | `TCP` `80,443` | `INBOUND` |
| `20` | **Internal web access** | `ALLOW` | `192.168.1.0/24` → `192.168.1.10` | `TCP` `80` | `BOTH` |
| `30` | **Block known attacker** | `BLOCK` | `45.33.32.156` → `ANY` | `ANY` | `BOTH` |
| `40` | **Protect database** | `BLOCK` | `ANY` → `192.168.1.20` | `TCP` `3306` | `INBOUND` |
| `50` | **Protect file server** | `BLOCK` | `ANY` → `192.168.1.30` | `TCP` `445` | `INBOUND` |
| `60` | **Block external SSH** | `BLOCK` | `ANY` → `192.168.1.0/24` | `TCP` `22` | `INBOUND` |
| `70` | **Internal DNS** | `ALLOW` | `192.168.1.0/24` → `8.8.8.8` | `UDP` `53` | `OUTBOUND` |

### Demonstration Walkthrough
1. **Verify Baseline Rules:** Open **Firewall rules** and inspect priority ordering and the default-deny behavior.
2. **Test Permitted Traffic:** In **Packet simulator**, run *Normal HTTP request* and *DNS query to 8.8.8.8* (`ALLOWED`).
3. **Trigger Attack & IDS Alerts:** Run *External attacker accessing file server* (`BLOCKED`, `CRITICAL`) or *SQL injection attempt* (`SELECT * FROM ...` payload alert).
4. **Trigger Threshold Detections:** Run *Port scan from attacker* or *Ping flood from attacker* to exceed the configurable 30s/10s IDS thresholds.
5. **Observe Live Traffic & Topology:** Start the **Live traffic generator** or launch animation on **Topology**, then click individual nodes to inspect traffic counters.
6. **Export Artifacts:** Download `firewall-rules.json`, `firewall-logs.csv`, and `security-summary.txt`.

---

## 🔌 API Reference

All endpoints except `/api/login` and `/api/logout` require an authenticated session (`401` otherwise). JSON responses follow `{ "status": "success" | "error", "message": "...", "data": ... }`.

<details>
<summary><b>Click to expand full REST API table (27 endpoints)</b></summary>

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/login` | Authenticate user and initialize session cookie |
| `POST` | `/api/logout` | Clear active user session |
| `GET` | `/api/dashboard-stats` | Aggregate metrics, protocol breakdown, 24h series, top blocked IPs & alerts |
| `GET` / `POST` | `/api/rules` | List ordered firewall rules or create a new rule |
| `PUT` / `DELETE` | `/api/rules/<id>` | Update rule fields, move priority (`up`/`down`), or delete rule |
| `POST` | `/api/rules/import` | Bulk import validated rules from a JSON array |
| `GET` | `/api/export/rules` | Download all rules as `firewall-rules.json` |
| `POST` | `/api/packet/check` | Validate, IDS-inspect, and rule-evaluate a synthetic packet |
| `POST` | `/api/traffic/start` | Enable traffic generator state flag |
| `POST` | `/api/traffic/stop` | Disable traffic generator state flag |
| `POST` | `/api/traffic/generate` | Generate and inspect one synthetic packet (`normal`, `attack`, `random`) |
| `GET` / `DELETE` | `/api/logs` | Query filtered packet history (limit 500) or clear logs & alerts |
| `GET` | `/api/export/logs` | Download filtered logs as `firewall-logs.csv` |
| `GET` | `/api/export/report` | Download plain-text `security-summary.txt` |
| `GET` | `/api/alerts` | Fetch latest 200 IDS alerts |
| `GET` / `PUT` | `/api/settings` | Read or update firewall policy, IDS thresholds, blacklist & whitelist |
| `GET` | `/api/topology/devices` | Topology device inventory with recent traffic & alert stats |
| `GET` | `/api/topology/connections` | Layered WAN/DMZ/LAN link definitions |
| `GET` | `/api/topology/live-packets` | Latest 30 inspected packets (or labeled demo entries when empty) |
| `POST` | `/api/topology/start` | Start topology packet animation with intensity & attack options |
| `POST` | `/api/topology/pause` | Pause topology simulation |
| `POST` | `/api/topology/reset` | Reset topology simulation flag (preserves SQLite packet history) |
| `GET` | `/api/topology/alerts` | Recent alerts for the topology panel (or labeled demo entries when empty) |
| `GET` | `/api/topology/statistics` | Live topology KPIs, throughput (Mbps), protocols & blocked sources |

</details>

---

## 🗄️ Database Schema

Defined in [`database/schema.sql`](database/schema.sql) with indexes on `packets(created_at)`, `packets(source_ip)`, and `alerts(created_at)`:

- `users` — Authenticated user accounts (`username`, `password_hash`)
- `firewall_rules` — Ordered policy rules, optional `start_time`/`end_time`, and `hit_count`
- `packets` — Every inspected packet, decision, matched rule, reason, risk level, and attack type
- `logs` — Audit log references linked to `packets(id)` (`ON DELETE CASCADE`)
- `alerts` — High/critical IDS alerts linked to `packets(id)` (`ON DELETE SET NULL`)
- `blacklisted_ips` & `whitelisted_ips` — IP trust lists with optional notes
- `settings` — Key-value configuration store (`firewall_enabled`, `default_policy`, thresholds, etc.)

---

## 🧪 Testing

Run the automated test suite (uses an isolated temporary SQLite database):

```powershell
py -m unittest discover -s tests -v
```

Covered test cases in [`tests/test_firewall.py`](tests/test_firewall.py):
- Session authentication enforcement (`401` on unauthenticated `/api/rules`)
- First-match `ALLOW` rule evaluation (`Internal web access`)
- Attacker blocking (`45.33.32.156` → port `445`) with `CRITICAL` IDS alerting
- Default-deny (`BLOCK`) fallback for unmatched packets
- Input validation errors (`400` on invalid IP addresses)
- Runtime default policy switching (`BLOCK` → `ALLOW`)

---

## ⚠️ Limitations & Future Scope

- **In-Memory IDS Windows:** Sliding-window counters (`_attempts`, `_ports`, `_icmp`) live in process memory and reset on server restart; rules, logs, alerts, and settings persist in SQLite.
- **Stateless Packet Model:** Evaluates application-level synthetic packet dicts rather than full TCP state tables or raw link-layer frames.
- **Localhost Binding:** Binds to `127.0.0.1` by default and is not hardened for public internet deployment (e.g., no CSRF tokens or multi-role RBAC).
- **Future Extensions:** Persistent IDS windows, optional isolated Scapy capture adapter, multi-user RBAC, CSRF protection, and stateful connection tracking.
