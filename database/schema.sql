CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL CHECK (action IN ('ALLOW', 'BLOCK')),
    source_ip TEXT NOT NULL DEFAULT 'ANY',
    destination_ip TEXT NOT NULL DEFAULT 'ANY',
    protocol TEXT NOT NULL DEFAULT 'ANY',
    source_port TEXT NOT NULL DEFAULT 'ANY',
    destination_port TEXT NOT NULL DEFAULT 'ANY',
    direction TEXT NOT NULL DEFAULT 'BOTH',
    priority INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    start_time TEXT,
    end_time TEXT,
    hit_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    packet_size INTEGER NOT NULL DEFAULT 64,
    payload TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL,
    decision TEXT NOT NULL,
    matched_rule TEXT,
    reason TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    attack_type TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (packet_id) REFERENCES packets(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_id INTEGER,
    source_ip TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (packet_id) REFERENCES packets(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS blacklisted_ips (
    ip TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS whitelisted_ips (
    ip TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_packets_created ON packets(created_at);
CREATE INDEX IF NOT EXISTS idx_packets_source ON packets(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
