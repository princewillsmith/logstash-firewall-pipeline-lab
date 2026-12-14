"""Offline tests: no Docker needed."""
import ipaddress
import re
import unittest
from pathlib import Path

from generator.panlog import FIELDS, flood_networks, line, scenario, threat, traffic

ROOT = Path(__file__).resolve().parent.parent
CONF = (ROOT / "logstash" / "pipeline" / "firewall.conf").read_text()


class TestGenerator(unittest.TestCase):
    def test_every_line_has_33_columns(self):
        lines, _ = scenario("ddos")
        self.assertTrue(all(len(l.split(",")) == len(FIELDS) == 33 for l in lines))

    def test_ddos_counts(self):
        lines, exp = scenario("ddos")
        self.assertEqual(len(lines), exp["sent"])
        self.assertEqual(exp, {"sent": 27300, "traffic_kept": 2800, "threat_kept": 500, "flood_denies": 24000})

    def test_normal_sources_never_in_flood_ranges(self):
        import random
        from generator.panlog import _internet_ip
        rng, flood = random.Random(1), flood_networks()
        for _ in range(2000):
            self.assertFalse(any(ipaddress.ip_address(_internet_ip(rng, flood)) in n for n in flood))

    def test_scenario_is_repeatable(self):
        self.assertEqual(scenario("ddos", seed=3)[1], scenario("ddos", seed=3)[1])

    def test_threat_has_name_and_severity(self):
        import random
        cols = line(threat(random.Random(1), "203.0.113.5", "reset-both", "X(1)", "critical")).split(",")
        self.assertEqual(cols[FIELDS.index("log_type")], "THREAT")
        self.assertEqual(cols[FIELDS.index("severity")], "critical")


class TestPipelineConfig(unittest.TestCase):
    def test_dissect_pattern_matches_generator_fields(self):
        pattern = re.search(r'"message" => "([^"]+)"', CONF).group(1)
        names = [m or None for m in re.findall(r"%\{([^}]*)\}", pattern)]
        expected = [None if f.startswith("future_use") else f for f in FIELDS]
        self.assertEqual(names, expected)

    def test_drop_happens_before_enrichment(self):
        self.assertLess(CONF.index('drop { id => "drop_flood_noise"'), CONF.index('date {'))
        self.assertLess(CONF.index('dissect {'), CONF.index('cidr {'))

    def test_threat_logs_are_never_dropped(self):
        # the drop branch is guarded by log_type == TRAFFIC
        guard = re.search(r'if \[log_type\] == "TRAFFIC" and \[action\] in \["deny", "drop"\] \{', CONF)
        self.assertIsNotNone(guard)
        self.assertEqual(CONF.count("drop {"), 1)

    def test_flood_file_is_valid_cidr(self):
        nets = flood_networks()
        self.assertGreaterEqual(len(nets), 1)
        self.assertTrue(all(isinstance(n, ipaddress.IPv4Network) for n in nets))

    def test_persistent_queue_enabled(self):
        yml = (ROOT / "logstash" / "config" / "logstash.yml").read_text()
        self.assertIn("queue.type: persisted", yml)


if __name__ == "__main__":
    unittest.main()
