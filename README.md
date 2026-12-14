# Logstash Firewall Log Pipeline: Drop Flood Noise, Keep Every Threat

A Logstash pipeline for Palo Alto-style firewall syslog that stays usable during a
DDoS. Deny noise from known flood sources is dropped at the ingestion edge,
before the expensive stages. Every THREAT log is kept. A disk-backed queue
means an Elasticsearch outage loses nothing.

```
firewall syslog (TCP 5514)
   │
   ▼
Logstash ── 1. dissect   split the CSV by position (cheap, no regex)
         ── 2. drop      TRAFFIC deny/drop from a flood subnet  ──► dropped
         ── 3. enrich    timestamp, types, service name, index routing
   │        persisted queue on disk (survives an ES outage)
   ▼
Elasticsearch  pan-traffic-*  pan-threat-*  pan-parse-errors-*   ──► Kibana
```

## Measured results

From `tests/test_live.py` on Logstash and Elasticsearch 9.1.0. The counts come
from Logstash's node stats API and from Elasticsearch, not from the generator.

| DDoS scenario (27,300 events) | Result |
|---|---|
| Received by Logstash | 27,300 |
| Flood deny noise dropped at the edge | 24,000 |
| Indexed | 3,300 |
| Threat logs sent / indexed | 500 / 500, including 300 from the flood sources |
| Index volume reduction | 87.9% |

| Elasticsearch outage (paused) | Result |
|---|---|
| Events sent while ES was down | 2,000 |
| Held in the persisted queue | yes |
| Indexed after recovery | 2,000 |
| Lost | 0 |

The 87.9% depends on the traffic mix in this scenario (24,000 flood denies
against 3,300 normal events). It shows the design works. It is not a
benchmark of any real network.

## Run it

```bash
make test        # 10 offline tests, no Docker
make up          # Elasticsearch + Logstash, plus the index template
make ddos        # send the DDoS scenario
make live        # 3 live tests: DDoS drop, ES outage, parse errors
make ui          # optional Kibana on localhost:5601
make down
```

## Design choices

- **Drop before enrich.** Under a flood most events are noise. Dropping them
  right after a cheap positional split saves the CPU of every later stage.
- **Never drop threats.** The drop branch only matches `TRAFFIC` with action
  `deny` or `drop`. Threat logs from the attacking subnets are the ones the
  SOC needs most, and the test proves all 300 survive.
- **Flood list as a file.** `flood_subnets.txt` is re-read every 10 seconds,
  so the SOC can add a subnet during an attack without restarting Logstash.
- **Persisted queue.** Events wait on disk while Elasticsearch is slow or down.
  The outage test pauses Elasticsearch, sends 2,000 events, and checks every one
  arrives after recovery.
- **Dead letter queue.** Events Elasticsearch rejects (mapping errors) are kept
  for replay, not lost.
- **Parse errors are visible.** A line that doesn't match goes to
  `pan-parse-errors-*` instead of disappearing.
- **Index template.** `src_ip` and `dst_ip` are `ip` fields, so Kibana and the
  tests can query by CIDR.

## Log format

`generator/panlog.py` writes PAN-OS-style TRAFFIC and THREAT logs, simplified
to 33 CSV columns in PAN-OS field order. All addresses come from documentation
ranges (RFC 5737) and private space.

## Scope

Lab project. The logs are synthetic. The pipeline, queue behaviour and counts
are real and repeatable.
