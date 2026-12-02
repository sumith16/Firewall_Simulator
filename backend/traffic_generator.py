import random


SCENARIOS = [
    {"name": "Normal HTTP", "source_ip": "192.168.1.60", "destination_ip": "192.168.1.10", "protocol": "TCP", "source_port": 51000, "destination_port": 80, "packet_size": 512, "direction": "OUTBOUND", "payload": "Demo HTTP request"},
    {"name": "HTTPS", "source_ip": "203.0.113.10", "destination_ip": "192.168.1.10", "protocol": "TCP", "source_port": 52000, "destination_port": 443, "packet_size": 900, "direction": "INBOUND", "payload": "Demo HTTPS handshake"},
    {"name": "SSH attempt", "source_ip": "45.33.32.156", "destination_ip": "192.168.1.50", "protocol": "TCP", "source_port": 44000, "destination_port": 22, "packet_size": 80, "direction": "INBOUND", "payload": "SSH login attempt"},
    {"name": "Database probe", "source_ip": "45.33.32.156", "destination_ip": "192.168.1.20", "protocol": "TCP", "source_port": 43000, "destination_port": 3306, "packet_size": 128, "direction": "INBOUND", "payload": "SELECT * FROM users"},
    {"name": "DNS query", "source_ip": "192.168.1.50", "destination_ip": "8.8.8.8", "protocol": "UDP", "source_port": 53000, "destination_port": 53, "packet_size": 80, "direction": "OUTBOUND", "payload": "DNS query"},
]


def make_traffic(mode="normal"):
    if mode == "normal":
        return dict(random.choice(SCENARIOS[:2] + [SCENARIOS[4]]))
    if mode == "attack":
        return dict(random.choice(SCENARIOS[2:4]))
    protocol = random.choice(("TCP", "UDP", "ICMP"))
    return {
        "source_ip": random.choice(("192.168.1.50", "192.168.1.60", "45.33.32.156", "203.0.113.10")),
        "destination_ip": random.choice(("192.168.1.10", "192.168.1.20", "192.168.1.30", "8.8.8.8")),
        "protocol": protocol,
        "source_port": random.randint(1024, 65535) if protocol != "ICMP" else None,
        "destination_port": random.choice((80, 443, 53, 3306, 445, 8080)) if protocol != "ICMP" else None,
        "packet_size": random.randint(64, 1400),
        "direction": random.choice(("INBOUND", "OUTBOUND")),
        "payload": "Generated {} demonstration packet".format(protocol),
    }
