# Build Specification: Flow- and BMP-Based Ransomware Detector for Three Datacenters

This document is an implementation specification. Read it in full before writing any code. Follow the milestone order in section 12. If something is not specified here, do not invent it: record the assumption in `docs/ASSUMPTIONS.md` and mark the code with `TODO(assumption)`.

---

## 0. Instructions for the model

1. Build the system exactly as specified in this document. Do not add components that are not requested.
2. Primary language: Python 3.12. Configuration: YAML. Deployment: Docker Compose.
3. Every threshold, window size, and port list must be configurable. Values in this document are defaults.
4. Do not invent vendor APIs, third-party output field names, or built-in topic names. For GoFlow2 and OpenBMP, write adapters that map the tool output to the internal schemas in section 5, and mark each mapping with `TODO(verify-version)`.
5. Every component must have unit tests. The pipeline must have an end-to-end test driven by the synthetic traffic generator (section 11).
6. Do not build anything listed as out of scope (section 2).

---

## 1. Objective

Detect the early stages of a ransomware attack inside the internal network of three datacenters (DC1, DC2, DC3) using traffic metadata (flow) and routing data (BMP), before mass encryption starts.

Attack stages in scope:

| Stage | Primary signal |
| --- | --- |
| Scanning and lateral movement | Fan-out to admin ports, new host-to-host or segment-to-segment edges |
| Management plane access | Connections to ESXi, vCenter, BMC (iLO/iDRAC), or backup consoles from sources outside the allowlist |
| Backup destruction | Connections to a backup repository from a host that is not a backup proxy |
| Exfiltration | Producer-consumer ratio (PCR) and outbound volume above baseline |
| C2 beaconing | Repeated connections at regular intervals to a rare destination |
| File share encryption | SMB volume spike from a single client to a file server |

The final detection is an alert raised by the correlator when several signals occur in sequence on the same host.

---

## 2. Scope

**In scope:**
- Per-DC pipeline: flow and BMP ingest, normalization, deduplication, enrichment, feature aggregation, stage 1 scoring.
- Central layer: message bus, feature store, edge baseline, exporter health, labels and allowlist, model training, correlator, alert manager, immutable storage.
- Synthetic traffic generator and end-to-end tests.

**Out of scope (do not build):**
- Payload inspection or DPI.
- Automated response (blocking, host isolation). Alerts are only forwarded to the SIEM.
- Supervised classifiers trained on public datasets (CTU-13, CIC-IDS2017, and similar).
- EDR, DNS log, AD log, and Zeek integrations. Provide a generic event interface in the rule engine (section 9.6) so these sources can be added later.

---

## 3. Environment assumptions

| Item | Value |
| --- | --- |
| Number of DCs | 3 (DC1, DC2, DC3), interconnected over DCI |
| DC topology | Spine-leaf, EVPN-VXLAN fabric, BGP |
| Spine | Route reflector or eBGP peer for all leaves. BMP source. Not used for flow export. |
| Server leaf | sFlow, sampled, exported before VXLAN encapsulation |
| Border leaf | sFlow, sampled, DCI and internet egress traffic |
| Internal firewall / service leaf | IPFIX, unsampled |
| VMware vDS on critical clusters | IPFIX, unsampled |
| Addressing | IPs are unique across DCs. If VRFs with overlapping IPs exist, host identity is `(vrf, ip)`. The code must support both modes via configuration. |
| Time | All exporters and servers sync to the same NTP source |
| Detector network | Dedicated management network, not joined to AD |

---

## 4. Architecture

### 4.1 Overview

```
                      DC1 / DC2 / DC3 (identical pipeline)
 ┌──────────────────────────────────────────────────────────────────────┐
 │ Server leaf  Border leaf  Critical vDS  Firewall      Spine (RR)     │
 │  (sFlow)      (sFlow)      (IPFIX)      (IPFIX)        (BMP)         │
 │      └────────────┴───────────┴────────────┘             │           │
 │                     │                                    │           │
 │             flow-collector                        bmp-collector      │
 │             (GoFlow2 + adapter)                   (OpenBMP + adapter)│
 │                     │                                    │           │
 │                     └──────────► local Kafka ◄───────────┘           │
 │                                     │                                │
 │                                   dedup                              │
 │                                     │                                │
 │                 prefix map ──►  enrichment  ◄── labels / ASN / intel │
 │                                     │                                │
 │                      ┌──────────────┴──────────────┐                 │
 │                 local raw store               feature-aggregator     │
 │                 (local ClickHouse)                  │                │
 │                                                scorer (stage 1)      │
 │                                                     │                │
 │                     MirrorMaker 2 (site.* topics only) ──► central   │
 └──────────────────────────────────────────────────────────────────────┘

             CENTRAL (management network, no AD, standby in another DC)
 ┌──────────────────────────────────────────────────────────────────────┐
 │                         central Kafka                                │
 │        ┌──────────────┬──────────────┬───────────────┐               │
 │  feature-store   edge-baseline  exporter-health  label-service       │
 │  (ClickHouse)                                    (allowlist)         │
 │        │              │              │               │               │
 │        └──── rule-engine ──── correlator ────────────┘               │
 │        │                         │                                   │
 │     trainer ──► model registry   alert-manager ──► SIEM              │
 │     (push models to DC scorers)  │                                   │
 │                            immutable-store (MinIO object lock)       │
 └──────────────────────────────────────────────────────────────────────┘
```

### 4.2 Architectural rules (must not be violated)

1. Raw flow never leaves a DC. Only topics prefixed with `site.` are sent to the central layer (section 6).
2. Deduplication must run before enrichment and aggregation.
3. Features that require complete data (fan-out, beaconing, new edges, management plane access, backup access) are computed only from records with `sampled = false`.
4. Volume features derived from sampled records must be multiplied by `sampling_rate`.
5. All network connections between components use mTLS. The internal CA is separate from AD CS.
6. Central components must have no dependency on AD (authentication, DNS, or CA).

---

## 5. Data schemas

All timestamps are UTC, epoch milliseconds (`int64`). All records are JSON on Kafka. Validate schemas with Pydantic v2.

### 5.1 `FlowRecord` (flow-collector adapter output)

```json
{
  "ts_start_ms": 1766300000000,
  "ts_end_ms": 1766300004000,
  "dc": "dc1",
  "exporter_ip": "10.255.1.11",
  "exporter_type": "server_leaf | border_leaf | vds | firewall",
  "sampled": true,
  "sampling_rate": 4096,
  "src_ip": "10.10.1.15",
  "dst_ip": "10.20.3.40",
  "src_port": 51544,
  "dst_port": 445,
  "proto": 6,
  "bytes": 1520,
  "packets": 12,
  "tcp_flags": 24,
  "vrf": null
}
```

`exporter_type` and `sampled` are not taken from the packet. They come from the exporter table in configuration (`exporters.yaml`, keyed by `exporter_ip`).

### 5.2 `PrefixMapEntry` (bmp-collector adapter output)

```json
{
  "ts_ms": 1766300000000,
  "dc": "dc1",
  "prefix": "10.10.1.15/32",
  "vrf": "prod",
  "leaf": "dc1-leaf-07",
  "next_hop_vtep": "10.250.1.7",
  "route_type": "evpn_t2 | evpn_t5 | ipv4_unicast",
  "action": "add | withdraw",
  "origin_as": 65101,
  "as_path": [65001, 65101]
}
```

The `next_hop_vtep -> leaf` and `route_target -> vrf` mappings come from `fabric.yaml`.

### 5.3 `EnrichedFlow`

`FlowRecord` plus:

```json
{
  "session_key": "sha1 hex of 5-tuple + time bucket",
  "src_leaf": "dc1-leaf-07", "src_vrf": "prod", "src_dc": "dc1",
  "dst_leaf": "dc2-leaf-02", "dst_vrf": "mgmt", "dst_dc": "dc2",
  "src_role": "workstation", "dst_role": "esxi_mgmt",
  "src_segment": "user-dc1", "dst_segment": "mgmt-dc2",
  "dst_external": false,
  "dst_asn": null,
  "dst_intel_hit": false,
  "bytes_scaled": 1520
}
```

`bytes_scaled = bytes * sampling_rate` when `sampled = true`, otherwise equal to `bytes`.

### 5.4 `HostFeatures` (topic `site.features`)

```json
{
  "dc": "dc1",
  "host": "10.10.1.15",
  "role": "workstation",
  "window": "5m | 1h | 24h",
  "window_end_ms": 1766300100000,
  "features": {
    "fanout_admin_ports": 0,
    "distinct_dst_hosts": 0,
    "distinct_dst_segments": 0,
    "mgmt_plane_conns_not_allowlisted": 0,
    "backup_repo_conns_not_proxy": 0,
    "smb_bytes_to_fileserver": 0,
    "bytes_out": 0,
    "bytes_in": 0,
    "pcr": 0.0,
    "bytes_out_external": 0,
    "distinct_external_asn": 0,
    "beacon_candidates": 0
  }
}
```

Features not computed for a given window are set to `null`, not `0`.

### 5.5 `EdgeSummary` (topic `site.edges`)

```json
{
  "dc": "dc1",
  "window_end_ms": 1766300100000,
  "src_host": "10.10.1.15", "src_role": "workstation", "src_segment": "user-dc1",
  "dst_host": "10.20.3.40", "dst_role": "esxi_mgmt", "dst_segment": "mgmt-dc2",
  "dst_port": 443, "proto": 6,
  "conns": 3, "bytes": 18200
}
```

Emitted every 5-minute window, from `sampled = false` records only.

### 5.6 `ScoreEvent` (topic `site.scores`)

```json
{
  "dc": "dc1", "host": "10.10.1.15", "role": "workstation",
  "window": "1h", "window_end_ms": 1766300100000,
  "model_version": "workstation-2026-12-21-01",
  "score": -0.71,
  "threshold": -0.62,
  "is_anomaly": true,
  "top_features": ["bytes_out", "pcr"]
}
```

### 5.7 `ExporterStats` (topic `site.exporter_stats`)

```json
{ "dc": "dc1", "exporter_ip": "10.255.1.11", "exporter_type": "server_leaf",
  "minute_end_ms": 1766300100000, "records": 18234, "bytes_scaled": 9123456789 }
```

### 5.8 `DetectionEvent` (correlator input, topic `central.events`)

```json
{
  "event_id": "uuid",
  "ts_ms": 1766300100000,
  "entity": "10.10.1.15",
  "entity_dc": "dc1",
  "type": "new_edge | new_edge_cross_dc | mgmt_plane_access | backup_repo_access | fanout_admin | egress_spike | beacon | smb_spike | score_anomaly | exporter_silent",
  "severity_hint": "low | medium | high",
  "detail": { }
}
```

### 5.9 `Alert` (topic `central.alerts`)

```json
{
  "alert_id": "uuid",
  "created_ms": 1766300100000,
  "entity": "10.10.1.15",
  "entity_dc": "dc1",
  "rule": "R1_full_chain",
  "severity": "critical | high | medium",
  "events": ["event_id", "event_id"],
  "summary": "Host 10.10.1.15 (dc1) opened a new edge to ESXi mgmt in dc2, accessed the backup repository in dc3, then external egress rose 12x above baseline"
}
```

---

## 6. Kafka topics

| Topic | Location | Producer | Consumer | Default retention |
| --- | --- | --- | --- | --- |
| `raw.flow` | Local | flow-collector adapter | dedup | 6 hours |
| `raw.bmp` | Local | bmp-collector adapter | enrichment (prefix map) | 7 days, compacted on `prefix+vrf` |
| `flow.dedup` | Local | dedup | enrichment | 6 hours |
| `flow.enriched` | Local | enrichment | raw store, feature-aggregator | 6 hours |
| `site.features` | Local, replicated to central | feature-aggregator | scorer, feature-store | 3 days |
| `site.edges` | Local, replicated to central | feature-aggregator | edge-baseline | 3 days |
| `site.scores` | Local, replicated to central | scorer | feature-store, rule-engine | 3 days |
| `site.exporter_stats` | Local, replicated to central | flow-collector adapter | exporter-health | 3 days |
| `central.events` | Central | edge-baseline, exporter-health, rule-engine | correlator | 7 days |
| `central.events.external` | Central | future external sources | rule-engine | 7 days |
| `central.alerts` | Central | correlator | alert-manager, immutable-store | 30 days |
| `central.models` | Central, replicated to DCs | trainer | scorer | compacted per role |
| `central.labels` | Central, replicated to DCs | label-service | enrichment, correlator | compacted |

Cross-site replication uses MirrorMaker 2. Only `site.*` topics are replicated to central, and only `central.models` and `central.labels` are replicated to DCs. When the DCI link is down, data waits in the local Kafka.

---

## 7. Configuration

Configuration layout:

```
config/
  site/dc1/exporters.yaml    # exporter_ip -> exporter_type, sampled, default sampling_rate
  site/dc1/fabric.yaml       # vtep -> leaf, route_target -> vrf
  site/dc1/pipeline.yaml     # windows, admin ports, model path
  central/labels/assets.csv  # ip/cidr, hostname, role, dc, segment, vrf
  central/labels/allowlist.yaml
  central/rules.yaml
  central/correlator.yaml
  central/alerting.yaml
```

Example `pipeline.yaml`:

```yaml
dedup:
  bucket_seconds: 60
  exporter_priority: [vds, firewall, server_leaf, border_leaf]
features:
  windows: [5m, 1h, 24h]
  admin_ports: [22, 135, 445, 3389, 5985, 5986]
  mgmt_roles: [esxi_mgmt, vcenter, bmc, backup_console]
  backup_repo_roles: [backup_repo]
  backup_proxy_roles: [backup_proxy]
  fileserver_roles: [file_server, nas]
beacon:
  window: 24h
  min_connections: 12
  max_cv: 0.15
  rare_destination_max_sources: 3
scorer:
  model_dir: /var/lib/detector/models
```

Example `allowlist.yaml`:

```yaml
rules:
  - name: backup-proxy-to-repo
    src_role: backup_proxy
    dst_role: backup_repo
    ports: [2500, 10006]          # TODO(assumption): set to the ports of the backup product in use
    schedule: "0 22 * * *"       # cron, marks the normal schedule
    duration_minutes: 360
  - name: jump-to-esxi
    src_role: jump_host
    dst_role: esxi_mgmt
    ports: [22, 443]
```

Minimum roles the system must recognize: `workstation`, `server`, `file_server`, `nas`, `esxi_mgmt`, `vcenter`, `bmc`, `backup_repo`, `backup_proxy`, `backup_console`, `domain_controller`, `jump_host`, `unknown`.

---

## 8. Per-DC components

### 8.1 flow-collector

- Run GoFlow2 to receive sFlow (UDP 6343) and NetFlow v9 / IPFIX (UDP 2055 and 4739). Ports are configurable.
- GoFlow2 publishes JSON to the local Kafka topic `goflow.raw`.
- Write `flow_adapter` (Python) that consumes `goflow.raw`, maps fields to `FlowRecord`, fills `exporter_type`, `sampled`, and `dc` from `exporters.yaml`, and publishes to `raw.flow`.
- Drop records from exporters not listed in `exporters.yaml` and count them in the `unknown_exporter_records` metric.
- `flow_adapter` also computes `ExporterStats` per exporter per minute and publishes to `site.exporter_stats`.

### 8.2 bmp-collector

- Run the OpenBMP collector, receiving BMP from at least two spines per DC.
- Write `bmp_adapter` that consumes OpenBMP parsed output (unicast, L3VPN, EVPN; `TODO(verify-version)` for topic and field names), maps it to `PrefixMapEntry`, and publishes to `raw.bmp`.
- For EVPN type-2 routes, take the host IP (/32 or /128). For type-5 routes, take the prefix. Derive `leaf` from `next_hop_vtep` via `fabric.yaml`.
- When the same route is received from two spines, store it once (key: `prefix + vrf`).

### 8.3 dedup

Goal: a session recorded by multiple exporters appears exactly once.

Algorithm:
1. `bucket = floor(ts_start_ms / (bucket_seconds * 1000))`.
2. Session key: `(vrf, src_ip, dst_ip, src_port, dst_port, proto, bucket)`. Also try the reversed direction so both directions of a TCP session merge.
3. Keep the first record per key in state with TTL `2 * bucket_seconds`.
4. When a new record arrives with an existing key, keep the record from the highest-priority exporter per `exporter_priority`. An unsampled record always wins over a sampled one.
5. Emit the record to `flow.dedup` when the key's TTL expires.

State lives in process memory with checkpoints to local RocksDB (use `rocksdict`) so it survives restarts.

Required unit test: the same session from a server leaf (sampled) and a firewall (unsampled) yields one record from the firewall.

### 8.4 enrichment

- Build a longest prefix match (LPM) table from `raw.bmp` (use `pytricia` or `py-radix`), separated per VRF. Keep it continuously updated from the topic, including withdrawals.
- Look up `src_ip` and `dst_ip` to fill `*_leaf`, `*_vrf`, `*_dc`.
- Look up `assets.csv` (delivered via `central.labels`) for `*_role` and `*_segment`. IPs not found get role `unknown`.
- IPs outside all internal prefixes: set `dst_external = true`, fill `dst_asn` from an offline IP-to-ASN database (file format configurable, for example MMDB), and `dst_intel_hit` from a threat intel IP list (text file, one IP or CIDR per line).
- Compute `bytes_scaled` and `session_key`.
- Publish to `flow.enriched`.

### 8.5 raw store

- Local ClickHouse in each DC, table `flows_enriched`, default TTL 14 days (configurable).
- For analyst queries only. Never replicated to central.

```sql
CREATE TABLE flows_enriched (
  ts_start DateTime64(3, 'UTC'),
  dc LowCardinality(String),
  exporter_ip IPv4, exporter_type LowCardinality(String), sampled UInt8,
  src_ip IPv4, dst_ip IPv4, src_port UInt16, dst_port UInt16, proto UInt8,
  bytes_scaled UInt64, packets UInt64,
  src_role LowCardinality(String), dst_role LowCardinality(String),
  src_segment LowCardinality(String), dst_segment LowCardinality(String),
  src_dc LowCardinality(String), dst_dc LowCardinality(String),
  dst_external UInt8, dst_asn Nullable(UInt32), dst_intel_hit UInt8
) ENGINE = MergeTree
PARTITION BY toDate(ts_start)
ORDER BY (src_ip, ts_start)
TTL toDateTime(ts_start) + INTERVAL 14 DAY;
```

Support IPv6 with `IPv6` columns when enabled in configuration.

### 8.6 feature-aggregator

Compute features per source host over tumbling windows `5m`, `1h`, `24h` from `flow.enriched`.

| Feature | Window | Unsampled only | Definition |
| --- | --- | --- | --- |
| `fanout_admin_ports` | 5m | Yes | Count of distinct `dst_ip` with `dst_port` in `admin_ports` |
| `distinct_dst_hosts` | 5m | Yes | Count of distinct internal `dst_ip` |
| `distinct_dst_segments` | 5m | Yes | Count of distinct `dst_segment` |
| `mgmt_plane_conns_not_allowlisted` | 5m | Yes | Connections to roles in `mgmt_roles` that match no allowlist rule |
| `backup_repo_conns_not_proxy` | 5m | Yes | Connections to `backup_repo_roles` from hosts not in `backup_proxy_roles` |
| `smb_bytes_to_fileserver` | 5m | No | Sum of `bytes_scaled` to port 445 where `dst_role` is in `fileserver_roles` |
| `bytes_out`, `bytes_in` | 1h | No | Sum of `bytes_scaled` sent and received by the host |
| `pcr` | 1h | No | `(bytes_out - bytes_in) / (bytes_out + bytes_in)`, `null` when the total is 0 |
| `bytes_out_external` | 1h | No | `bytes_scaled` to `dst_external = true` |
| `distinct_external_asn` | 1h | No | Count of distinct `dst_asn` |
| `beacon_candidates` | 24h | Yes | Number of `(src, dst)` pairs that pass the beacon rule below |

Beacon rule per `(src_ip, dst_ip, dst_port)`:
1. Collect `ts_start` of every connection within 24 hours, sort, and compute inter-arrival times (IAT).
2. The pair passes when `connection count >= min_connections` and `coefficient of variation of IAT (std / mean) <= max_cv`.
3. The destination is rare when the number of distinct source hosts to that `dst_ip` within 24 hours is `<= rare_destination_max_sources`.
4. A pair must satisfy both 2 and 3 to count.

Output: `HostFeatures` to `site.features` and `EdgeSummary` to `site.edges`. Beacon pair details go in the `24h` record so the rule engine can include them in event `detail`.

### 8.7 scorer (stage 1)

- One Isolation Forest model (`sklearn.ensemble.IsolationForest`) per role, on the `1h` window.
- Feature vector: `distinct_dst_hosts`, `distinct_dst_segments`, `bytes_out`, `bytes_in`, `pcr`, `bytes_out_external`, `distinct_external_asn`, `smb_bytes_to_fileserver`. Replace `null` with the training median stored in the model artifact. Apply `log1p` to volume features.
- Load models from `central.models` (section 9.5). If no model exists for a role, skip scoring and increment the `model_missing` metric.
- `score = model.score_samples(x)`. `is_anomaly = score < threshold`, where `threshold` is stored in the model artifact.
- `top_features`: the two features with the largest absolute z-score against training statistics.
- Publish `ScoreEvent` to `site.scores`.

---

## 9. Central components

### 9.1 Central Kafka and replication

- Central Kafka with mTLS. MirrorMaker 2 at central pulls `site.*` topics from each DC and prefixes them with the site name (for example `dc1.site.features`).
- Central consumers subscribe to the pattern `dc*.site.<name>`.

### 9.2 feature-store

Central ClickHouse. Minimum tables: `host_features`, `edges`, `scores`, `exporter_stats`, `events`, `alerts`. Default retention 90 days, except `alerts` and `events` at 1 year. Write the full DDL in `central/clickhouse/schema.sql`.

### 9.3 edge-baseline

- Edge keys: `(src_segment, dst_segment, dst_role, dst_port, proto)` for the segment-level baseline, and `(src_host, dst_host, dst_port, proto)` for the host-level baseline.
- Default learning period: 21 days (`learning_days`). During learning, edges are recorded without emitting events.
- After the baseline matures, an edge never seen before emits a `DetectionEvent`:
  - `new_edge` when the host-level edge is new but the segment-level edge is known, `severity_hint = low`.
  - `new_edge` when the segment-level edge is also new, `severity_hint = medium`.
  - `new_edge_cross_dc` when `src_dc != dst_dc` and the segment-level edge is new, `severity_hint = high`.
- Edges matching an allowlist rule emit no event.
- `last_seen` is updated continuously. Edges unseen for more than 90 days are removed from the baseline.

### 9.4 exporter-health

- Compute the median `records` per exporter for the same hour-of-week over previous weeks, with at least 2 weeks of data.
- Emit `exporter_silent` (`severity_hint = high`) when an exporter sends nothing for `silent_minutes` (default 5).
- Emit `exporter_silent` (`severity_hint = medium`) when `records` over the last 15 minutes fall below `drop_ratio` (default 0.2) times the median.
- The entity for these events is `exporter_ip`, not a host.

### 9.5 trainer and model registry

- Default schedule: weekly. Can also be triggered manually via CLI.
- Data: `host_features` on the `1h` window for the last 21 days, per role, excluding host windows that have a `high` or `critical` alert.
- Minimum 500 rows per role. Below that, no model is built for the role and the trainer logs it.
- Default parameters: `n_estimators=200`, `contamination="auto"`, fixed `random_state`.
- `threshold` = 0.5th percentile of `score_samples` on training data (configurable).
- Artifact: a `joblib` file containing the model, feature list, medians, per-feature mean and std, threshold, version, and SHA-256 hash. Store it in the MinIO bucket `models`. Publish metadata to `central.models` (compacted per role). Scorers download the artifact and verify the hash before use.

### 9.6 rule-engine

Turns central data into `DetectionEvent`s on `central.events`:

| Event | Source | Default condition |
| --- | --- | --- |
| `fanout_admin` | `host_features` 5m | `fanout_admin_ports >= 20` |
| `mgmt_plane_access` | `host_features` 5m | `mgmt_plane_conns_not_allowlisted >= 1` |
| `backup_repo_access` | `host_features` 5m | `backup_repo_conns_not_proxy >= 1` |
| `smb_spike` | `host_features` 5m | `smb_bytes_to_fileserver` above the host's 14-day 99th percentile |
| `egress_spike` | `host_features` 1h | `bytes_out_external` above 10x the host's 14-day median, and at least 1 GB |
| `beacon` | `host_features` 24h | `beacon_candidates >= 1` |
| `score_anomaly` | `site.scores` | `is_anomaly = true` |

All values in this table are configuration defaults, not calibrated results. Define them in `rules.yaml`. The rule engine also consumes events from external sources on `central.events.external` using the `DetectionEvent` schema. This is the extension point for EDR or AD logs.

### 9.7 correlator

Per-entity (host) state machine. State is stored in Redis with TTL.

- Each incoming event is appended to the entity timeline, with TTL `correlation_window_hours` (default 72 hours).
- Rules are evaluated on every new event:

| Rule | Event sequence within the window | Severity |
| --- | --- | --- |
| `R1_full_chain` | (`new_edge_cross_dc` or `mgmt_plane_access`) then `backup_repo_access` then (`egress_spike` or `smb_spike`) | critical |
| `R2_mgmt_then_backup` | `mgmt_plane_access` then `backup_repo_access` | high |
| `R3_recon_then_mgmt` | `fanout_admin` then `mgmt_plane_access` | high |
| `R4_exfil_with_beacon` | `beacon` and `egress_spike` on the same entity | high |
| `R5_anomaly_plus_signal` | `score_anomaly` and at least one other event with `severity_hint` `medium` or `high` | medium |
| `R6_exporter_silent` | `exporter_silent` with `severity_hint = high` | high |

- "Then" means the next event's `ts_ms` is greater than the previous one.
- An entity raises at most one alert per rule per 24 hours. When a higher-severity rule fires, the earlier alert is marked `superseded`.
- Alert `summary` includes the host, DC, and event sequence. Summary language is configurable, default Indonesian.
- Rules are defined in `correlator.yaml`, not hardcoded, so new rules can be added without code changes.

### 9.8 alert-manager

- Consumes `central.alerts`, deduplicates, and prioritizes.
- Sends to the SIEM via syslog over TLS in CEF format, or via HTTP webhook with JSON. Selected in `alerting.yaml`.
- Retries with exponential backoff. Alerts that fail to send are persisted and retried, never dropped.

### 9.9 immutable-store

- MinIO with object lock in compliance mode. Buckets: `alerts`, `events-archive`, `audit`, `models`.
- Default retention: 1 year for `alerts` and `audit`.
- Every central component writes audit logs (configuration changes, new models, alerts sent) to the `audit` bucket.

### 9.10 label-service

- Reads `assets.csv` and `allowlist.yaml`, validates them, and publishes to `central.labels`.
- Provide `sync_ipam.py` with an abstract `AssetSource` interface. The initial implementation reads CSV. Mark real IPAM/CMDB integration as `TODO(integration)`.

---

## 10. Platform security

- All detector hosts live on the management network, are not joined to AD, and use local accounts.
- mTLS for Kafka, ClickHouse, Redis, MinIO, and all internal HTTP. Certificates come from a detector-specific internal CA.
- No central component port is reachable from workload segments.
- Central components can run active-standby across two DCs. Provide a `central-standby` Compose profile and document the failover procedure in `docs/FAILOVER.md`.

---

## 11. Testing

### 11.1 Unit tests (required, pytest)

- Dedup: duplicate sessions from two exporters, exporter priority, bidirectional sessions.
- LPM: an EVPN type-2 /32 host route wins over a type-5 prefix, and a withdrawal removes the entry.
- Features: `pcr`, `fanout_admin_ports`, beacon rule (pass and fail cases), `sampling_rate` scaling.
- Correlator: the correct event order fires R1, the reversed order does not, TTL expiry clears state.
- Allowlist: connections matching a rule emit no event.

### 11.2 Synthetic traffic generator

Build `tools/flowgen/` that writes `FlowRecord`s directly to each DC's `raw.flow`, with two modes:

1. **Normal**: 21 days of accelerated traffic with daily workstation and file server patterns, nightly backup jobs matching the allowlist, and scheduled cross-DC replication.
2. **Attack**: a sequential scenario on one host in DC1:
   - T+0: fan-out to ports 445 and 3389 across 40 internal hosts.
   - T+2h: new connection to ESXi management in DC2 on port 443.
   - T+20h: connection to the backup repository in DC3.
   - T+30h: outbound traffic to an external ASN at 15x baseline, plus periodic connections every 300 seconds (5% jitter) to one external IP.

The generator must also be able to simulate an exporter that stops sending.

### 11.3 Acceptance criteria

| No | Criterion |
| --- | --- |
| 1 | The attack scenario produces an `R1_full_chain` alert with severity `critical` for the correct host. |
| 2 | Seven days of normal traffic after the baseline matures produce zero `critical` alerts. |
| 3 | A session recorded by two exporters appears exactly once in `flow.enriched`. |
| 4 | A stopped exporter produces an `R6_exporter_silent` alert within 10 minutes. |
| 5 | No record from `raw.*` or `flow.*` topics appears in the central Kafka. |
| 6 | After a 1-hour DCI outage and recovery, no `site.*` data is lost. |
| 7 | Replacing a model in the registry makes scorers use the new version without a restart. |

---

## 12. Build order

Work sequentially. Do not start the next milestone until the current milestone's tests pass.

| Milestone | Scope | Done when |
| --- | --- | --- |
| M1 | Repo structure, Pydantic schemas, configuration, Docker Compose for site and central (Kafka, ClickHouse, Redis, MinIO) | `docker compose up` runs and schema tests pass |
| M2 | flow_adapter, bmp_adapter, traffic generator normal mode | Valid records land in `raw.flow` and `raw.bmp` |
| M3 | dedup, enrichment, raw store | Dedup and LPM unit tests pass, data lands in local ClickHouse |
| M4 | feature-aggregator | Feature unit tests pass, `site.features` and `site.edges` are populated |
| M5 | MirrorMaker 2, central feature-store, label-service | Acceptance criteria 5 and 6 pass |
| M6 | edge-baseline, exporter-health, rule-engine | Events appear on `central.events`, criterion 4 passes |
| M7 | trainer, model registry, scorer | Criterion 7 passes |
| M8 | correlator, alert-manager, immutable-store | Criteria 1, 2, and 3 pass |
| M9 | Documentation: `README.md`, `docs/ARCHITECTURE.md`, `docs/OPERATIONS.md`, `docs/FAILOVER.md`, `docs/ASSUMPTIONS.md` | All documents exist and match the code |

---

## 13. Expected repository layout

```
ransomware-detector/
  README.md
  docs/
  config/
    site/dc1/ ... dc3/
    central/
  deploy/
    site/docker-compose.yml
    central/docker-compose.yml
  src/detector/
    common/        # schemas, kafka client, mTLS, logging, metrics
    site/
      flow_adapter/
      bmp_adapter/
      dedup/
      enrichment/
      aggregator/
      scorer/
    central/
      feature_store/
      edge_baseline/
      exporter_health/
      rule_engine/
      correlator/
      trainer/
      alert_manager/
      label_service/
  central/clickhouse/schema.sql
  tools/flowgen/
  tests/
    unit/
    e2e/
```

Every service exposes Prometheus metrics at `/metrics` and a health check at `/healthz`.
