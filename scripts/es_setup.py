"""Create the index template for pan-* so IPs, ports and keywords get the right types."""
import json, os, sys, urllib.request, urllib.error

ES = os.environ.get("ES_URL", "http://127.0.0.1:9200").rstrip("/")
KW = {"type": "keyword"}
TEMPLATE = {
    "index_patterns": ["pan-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {"properties": {
            "@timestamp": {"type": "date"},
            "src_ip": {"type": "ip"}, "dst_ip": {"type": "ip"},
            "src_port": {"type": "integer"}, "dst_port": {"type": "integer"},
            "bytes": {"type": "long"}, "session_id": {"type": "long"}, "repeat_count": {"type": "integer"},
            **{f: KW for f in ["log_type", "subtype", "serial", "rule", "app", "vsys", "from_zone", "to_zone",
                               "inbound_if", "outbound_if", "action", "protocol", "service",
                               "threat_name", "severity", "tags"]},
        }},
    },
}
req = urllib.request.Request(f"{ES}/_index_template/pan-firewall", method="PUT",
                             data=json.dumps(TEMPLATE).encode(), headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        print("index template pan-firewall:", json.loads(r.read()))
except urllib.error.HTTPError as e:
    sys.exit(f"ES returned {e.code}: {e.read().decode()[:300]}")
