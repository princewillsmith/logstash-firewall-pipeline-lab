"""Generate PAN-OS-style firewall syslog (TRAFFIC and THREAT, CSV) and send it to Logstash.

The layout follows the order of the first PAN-OS syslog fields, simplified to
33 columns so TRAFFIC and THREAT share one dissect pattern. Addresses come from
the documentation ranges (RFC 5737) and private space, never real hosts.

    python -m generator.panlog --scenario ddos --host 127.0.0.1 --port 5514
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import random
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

FIELDS = [
    "future_use1", "receive_time", "serial", "log_type", "subtype", "future_use2",
    "generated_time", "src_ip", "dst_ip", "nat_src", "nat_dst", "rule", "src_user",
    "dst_user", "app", "vsys", "from_zone", "to_zone", "inbound_if", "outbound_if",
    "log_profile", "future_use3", "session_id", "repeat_count", "src_port", "dst_port",
    "nat_sport", "nat_dport", "flags", "protocol", "action", "misc", "severity",
]
SERIAL = "007951000012345"
WEB = "10.20.0.10"                       # DMZ web server
FLOOD_FILE = Path(__file__).resolve().parent.parent / "logstash" / "config" / "flood_subnets.txt"


def flood_networks() -> list[ipaddress.IPv4Network]:
    nets = []
    for line in FLOOD_FILE.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            nets.append(ipaddress.ip_network(line))
    return nets


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")


def _ip_in(net: ipaddress.IPv4Network, rng: random.Random) -> str:
    return str(net.network_address + rng.randrange(1, net.num_addresses - 1))


def _internet_ip(rng: random.Random, avoid: list[ipaddress.IPv4Network]) -> str:
    # 192.0.2.0/24 (TEST-NET-1) and 100.64.0.0/10 stand in for normal internet clients
    pool = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("100.64.0.0/10")]
    while True:
        ip = ipaddress.ip_address(_ip_in(rng.choice(pool), rng))
        if not any(ip in n for n in avoid):
            return str(ip)


def line(rec: dict) -> str:
    row = [str(rec.get(f, "")) for f in FIELDS]
    assert all("," not in v for v in row), "CSV values must not contain commas"
    return ",".join(row)


def traffic(rng, src, action, dport=443, app="ssl", subtype="end", nbytes=None) -> dict:
    t = _ts()
    return {
        "future_use1": "1", "receive_time": t, "serial": SERIAL, "log_type": "TRAFFIC",
        "subtype": subtype if action == "allow" else "drop" if action == "drop" else "deny",
        "future_use2": "", "generated_time": t, "src_ip": src, "dst_ip": WEB,
        "nat_src": "", "nat_dst": "", "rule": "allow-web" if action == "allow" else "interzone-default",
        "src_user": "", "dst_user": "", "app": app if action == "allow" else "incomplete",
        "vsys": "vsys1", "from_zone": "untrust", "to_zone": "dmz",
        "inbound_if": "ethernet1/1", "outbound_if": "ethernet1/2", "log_profile": "to-siem",
        "future_use3": "", "session_id": rng.randrange(10_000, 9_999_999), "repeat_count": 1,
        "src_port": rng.randrange(1024, 65535), "dst_port": dport, "nat_sport": 0, "nat_dport": 0,
        "flags": "0x0", "protocol": "tcp", "action": action,
        "misc": nbytes if nbytes is not None else (rng.randrange(400, 90_000) if action == "allow" else 0),
        "severity": "",
    }


def threat(rng, src, action, name, severity, dport=443) -> dict:
    rec = traffic(rng, src, "allow", dport=dport, app="web-browsing")
    rec.update({"log_type": "THREAT", "subtype": "vulnerability", "rule": "allow-web",
                "action": action, "misc": name, "severity": severity})
    return rec


THREATS = [("Apache-Log4j-RCE(91991)", "critical"), ("SQL-Injection(54310)", "high"),
           ("TCP-SYN-Flood(8501)", "critical"), ("Port-Scan(8001)", "medium")]


def scenario(name: str, seed: int = 7, scale: int = 1) -> tuple[list[str], dict]:
    """Return (log lines, expected counts). The counts are what the tests check."""
    rng = random.Random(seed)
    flood = flood_networks()
    lines: list[str] = []
    exp = {"sent": 0, "traffic_kept": 0, "threat_kept": 0, "flood_denies": 0}

    def add(rec, kind):
        lines.append(line(rec))
        exp["sent"] += 1
        exp[kind] += 1

    normal = {"allow": 2400, "deny": 400, "threat": 200}
    if name == "baseline":
        flood_deny, flood_threat = 0, 0
    elif name == "ddos":
        flood_deny, flood_threat = 24_000, 300
    elif name == "threats-only":
        normal = {"allow": 0, "deny": 0, "threat": 2000}
        flood_deny, flood_threat = 0, 0
    else:
        raise ValueError(name)
    normal = {k: v * scale for k, v in normal.items()}
    flood_deny, flood_threat = flood_deny * scale, flood_threat * scale

    for _ in range(normal["allow"]):
        add(traffic(rng, _internet_ip(rng, flood), "allow"), "traffic_kept")
    for _ in range(normal["deny"]):
        add(traffic(rng, _internet_ip(rng, flood), "deny", dport=rng.choice([22, 3389, 23])), "traffic_kept")
    for _ in range(normal["threat"]):
        n, sev = rng.choice(THREATS)
        add(threat(rng, _internet_ip(rng, flood), rng.choice(["alert", "reset-both"]), n, sev), "threat_kept")
    for _ in range(flood_deny):
        add(traffic(rng, _ip_in(rng.choice(flood), rng), rng.choice(["deny", "drop"]),
                    dport=rng.randrange(1, 1024)), "flood_denies")
    for _ in range(flood_threat):
        # Threat logs from the flood sources must survive the noise filter.
        add(threat(rng, _ip_in(rng.choice(flood), rng), "reset-both", "TCP-SYN-Flood(8501)", "critical"),
            "threat_kept")
    rng.shuffle(lines)
    return lines, exp


def send(lines: list[str], host: str = "127.0.0.1", port: int = 5514, rate: int = 0) -> None:
    """Send over TCP syslog, one event per line. rate=0 means as fast as possible."""
    with socket.create_connection((host, port), timeout=10) as s:
        if rate <= 0:
            s.sendall(("\n".join(lines) + "\n").encode())
            return
        batch = max(1, rate // 10)
        for i in range(0, len(lines), batch):
            s.sendall(("\n".join(lines[i:i + batch]) + "\n").encode())
            time.sleep(0.1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="ddos", choices=["baseline", "ddos", "threats-only"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5514)
    ap.add_argument("--scale", type=int, default=1)
    ap.add_argument("--rate", type=int, default=0, help="events per second, 0 = as fast as possible")
    ap.add_argument("--dry-run", action="store_true", help="print 3 lines and the counts, send nothing")
    a = ap.parse_args()
    lines, exp = scenario(a.scenario, scale=a.scale)
    if a.dry_run:
        print("\n".join(lines[:3]))
    else:
        send(lines, a.host, a.port, a.rate)
    print(json.dumps(exp))
