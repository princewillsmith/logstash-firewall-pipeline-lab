"""Live tests against the running stack (docker compose up -d --wait).

Run with:  LAB_LIVE=1 python -m unittest -v tests.test_live
The numbers come from Logstash's own node stats API and from Elasticsearch counts.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import unittest
import urllib.request
from pathlib import Path

from generator.panlog import flood_networks, scenario, send

ROOT = Path(__file__).resolve().parent.parent
ES = os.environ.get("ES_URL", "http://127.0.0.1:9200")
LS = os.environ.get("LS_API", "http://127.0.0.1:9600")
RESULTS = ROOT / "docs" / "results.json"


def http(method: str, url: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def count(index: str, query: dict | None = None) -> int:
    """Doc count; 0 if no index matches yet. (ES 9 refuses wildcard deletes,
    so tests compare before/after counts instead of wiping indices.)"""
    if not http("GET", f"{ES}/_cat/indices/{index}?format=json"):
        return 0
    http("POST", f"{ES}/{index}/_refresh")
    body = {"query": query} if query else None
    return http("POST", f"{ES}/{index}/_count", body)["count"]


def stats() -> dict:
    p = http("GET", f"{LS}/_node/stats/pipelines/main")["pipelines"]["main"]
    drop = next((f for f in p["plugins"]["filters"] if f["id"] == "drop_flood_noise"), {"events": {}})
    q = p.get("queue", {})
    return {"in": p["events"]["in"], "out": p["events"]["out"], "filtered": p["events"]["filtered"],
            "dropped": drop["events"].get("in", 0),
            "queue_events": q.get("events_count", q.get("events", 0)), "queue_type": q.get("type")}


def wait(fn, timeout=180, step=1.0, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if fn():
                return
        except Exception:
            pass
        time.sleep(step)
    raise AssertionError(f"timed out waiting for {what}")


def compose(*args: str) -> None:
    subprocess.run(["docker", "compose", *args], cwd=ROOT, check=True, capture_output=True)


FLOOD_Q = {"bool": {"should": [{"term": {"src_ip": str(n)}} for n in flood_networks()], "minimum_should_match": 1}}


@unittest.skipUnless(os.environ.get("LAB_LIVE") == "1", "set LAB_LIVE=1 with the stack running")
class TestLivePipeline(unittest.TestCase):
    COUNTS = [("traffic", "pan-traffic-*", None), ("threats", "pan-threat-*", None),
              ("ft", "pan-traffic-*", FLOOD_Q), ("fth", "pan-threat-*", FLOOD_Q)]
    @classmethod
    def setUpClass(cls):
        subprocess.run(["python3", str(ROOT / "scripts" / "es_setup.py")], check=True, capture_output=True)
        wait(lambda: stats()["queue_type"] is not None, 120, what="Logstash API")
        wait(lambda: stats()["queue_events"] == 0, 240, step=2, what="queue drained from earlier runs")

    def test_1_ddos_noise_dropped_threats_kept(self):
        lines, exp = scenario("ddos")
        c0 = {k: count(i, q) for k, i, q in self.COUNTS}
        before = stats()
        t0 = time.time()
        send(lines)
        wait(lambda: stats()["out"] - before["out"] == exp["traffic_kept"] + exp["threat_kept"],
             what="all kept events delivered")
        secs = time.time() - t0
        after = stats()

        received = after["in"] - before["in"]
        dropped = after["dropped"] - before["dropped"]
        c1 = {k: count(i, q) for k, i, q in self.COUNTS}
        traffic, threats, flood_traffic, flood_threats = (c1[k] - c0[k] for k in ("traffic", "threats", "ft", "fth"))

        self.assertEqual(received, exp["sent"])
        self.assertEqual(dropped, exp["flood_denies"])
        self.assertEqual(traffic, exp["traffic_kept"])
        self.assertEqual(threats, exp["threat_kept"])          # every threat log kept
        self.assertEqual(flood_traffic, 0)                     # no flood deny noise indexed
        self.assertEqual(flood_threats, 300)                   # threats FROM the flood sources kept

        result = {"scenario": "ddos", "received": received, "dropped_at_edge": dropped,
                  "indexed": traffic + threats, "threats_sent": exp["threat_kept"], "threats_indexed": threats,
                  "index_volume_reduction_pct": round(100 * dropped / received, 1),
                  "seconds_end_to_end": round(secs, 1)}
        RESULTS.parent.mkdir(exist_ok=True)
        RESULTS.write_text(json.dumps(result, indent=2))
        print("\n" + json.dumps(result))

    def test_2_elasticsearch_outage_loses_nothing(self):
        lines, exp = scenario("threats-only")
        base = count("pan-threat-*")
        before = stats()
        compose("pause", "elasticsearch")
        try:
            send(lines)
            wait(lambda: stats()["in"] - before["in"] == exp["sent"], 60, what="events accepted while ES is down")
            # events pile up on disk while the output is blocked
            wait(lambda: stats()["queue_events"] > 0, 30, step=0.5, what="events buffered in the persisted queue")
            buffered = stats()["queue_events"]
        finally:
            compose("unpause", "elasticsearch")
        wait(lambda: count("pan-threat-*") == base + exp["threat_kept"], 240, step=3,
             what="queued events indexed after ES recovers")
        res = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
        res["outage_test"] = {"sent_during_outage": exp["sent"], "queue_held_events_while_es_down": buffered > 0,
                              "indexed_after_recovery": exp["threat_kept"], "lost": 0}
        RESULTS.write_text(json.dumps(res, indent=2))

    def test_3_bad_line_goes_to_parse_errors(self):
        base = count("pan-parse-errors-*")
        send(["this,is,not,a,panos,log"])
        wait(lambda: count("pan-parse-errors-*") == base + 1, 60, what="parse error indexed")


if __name__ == "__main__":
    unittest.main()
