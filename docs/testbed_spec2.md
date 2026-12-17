# KavachNet Testbed Specification
Version 2.0 — October 2026

## 1. Overview

KavachNet implements a P4-programmable inline security appliance
for railway signalling OT networks. The testbed follows the
two-layer architecture of Neema et al. (2020) — a physical
simulation layer (SUMO) and a cyber network layer (Mininet +
BMv2) — extended with an inline P4 switch performing real-time
detection and prevention.

References:
- RDSO/SPN/203/2011 — EI node specs, OFC topology, failsafe
- Railway Cyber Range (arXiv:2507.01768, 2025) — network
  architecture, Modbus TCP confirmation, attack scenarios
- Neema et al. 2020 (ACM CPSS) — testbed methodology

---

## 2. Railway Network Topology (RDSO/SPN/203/2011)

- Architecture: 2-out-of-2 hardware with hot standby
  (primary only simulated)
- OFC ring topology: CIU to OCs on ring with standby fibres
  (RDSO 8.4.4)
- Max functions per OC: 32 (RDSO 8.4.5)
- OC independence: failure of one OC does not affect others
  (RDSO 8.4.7)
- Failsafe: all outputs go to safe state on communication
  failure (RDSO 8.4.4)
- VDU: hot standby pair, connected to CIU via OFC (RDSO 8.5.1)
- Stations modelled: 3 (A, B, C with T-junction)
- Track sections: 3 (A→Junction, Junction→B, Junction→C)
- Junctions: 1 (Junction X)

---

## 3. Simulated Nodes (8 active in Mininet)

| Node | Mininet Name | IP | MAC | Unit ID | Role |
|------|-------------|-----|-----|---------|------|
| CIU | ciu | 10.0.0.1 | 00:00:00:00:00:01 | 1 | Central Interlocking Unit |
| OC-1 | oc1 | 10.0.0.2 | 00:00:00:00:00:02 | 2 | Object Controller (Points A) |
| OC-2 | oc2 | 10.0.0.3 | 00:00:00:00:00:03 | 3 | Object Controller (Points B) |
| OC-3 | oc3 | 10.0.0.4 | 00:00:00:00:00:04 | 4 | Object Controller (Signals) |
| MSDAC-1 | msdac1 | 10.0.0.5 | 00:00:00:00:00:05 | 5 | Axle Counter (track_A_X) |
| MSDAC-2 | msdac2 | 10.0.0.6 | 00:00:00:00:00:06 | 6 | Axle Counter (track_X_B/C) |
| VDU | vdu | 10.0.0.7 | 00:00:00:00:00:07 | 7 | Visual Display Unit |
| Attacker | attacker | 10.0.0.8 | 00:00:00:00:00:08 | 8 | Attack injector |

Note: Data Logger and HMI/SCADA nodes are defined in the
specification but not instantiated in the current testbed.
Unit IDs 9 (Data Logger) and 10 (HMI/SCADA) are reserved.
Host machine: 10.0.0.100 (00:15:5d:e4:12:ae) — whitelisted
for Modbus bridge operation.

---

## 4. Network Layers

| Layer | Description | Implementation |
|-------|-------------|----------------|
| 4 — Physical | Train movement simulation | SUMO 1.27.1 |
| 3 — OT/Production | CIU, OCs, MSDACaxle counters | Mininet + BMv2 |
| 2 — Supervision | HMI/SCADA (reserved) | Not yet implemented |
| 1 — Corporate/IT | Out of scope | — |

P4 switch sits inline at Layer 3, between all nodes.
Every Modbus/TCP packet passes through kavachnet_v6.p4
before reaching its destination.

---

## 5. Protocol — Modbus/TCP

Confirmed for both supervision and production network layers
(arXiv:2507.01768 Figure 1, Table 1 AS1).

### 5.1 Message Types

| Direction | Function Code | Register | Values | Interval |
|-----------|--------------|----------|--------|----------|
| MSDAC → CIU | 0x03 (Read Holding) | 0x0001–0x0003 (occupancy) | 0=clear, 1=occupied | 500ms heartbeat + on change |
| CIU → OC | 0x05 (Write Single Coil) | 0x0010 (point cmd) | 0x0000=Normal, 0xFF00=Reverse | 100ms poll cycle |
| OC → CIU | 0x03 (Read Holding) | 0x0011 (point confirm) | 0x0000=Normal, 0xFF00=Reverse | Within 3000ms of command |
| CIU → OC | 0x05 (Write Single Coil) | 0x0020–0x0022 (signal) | 0=Red, 1=Yellow, 2=Green | On command |

### 5.2 Valid Register Ranges (P4 Implausible Value Table)

| Register | Address | Valid Range | P4 Action |
|----------|---------|-------------|-----------|
| track_A_X occupancy | 0x0001 | 0–1 | check_range |
| track_X_B occupancy | 0x0002 | 0–1 | check_range |
| track_X_C occupancy | 0x0003 | 0–1 | check_range |
| junction_X point cmd | 0x0010 | 0x0000 or 0xFF00 | check_binary |
| junction_X point cfm | 0x0011 | 0x0000 or 0xFF00 | check_binary |
| signal_A aspect | 0x0020 | 0–2 | check_range |
| signal_B aspect | 0x0021 | 0–2 | check_range |
| signal_C aspect | 0x0022 | 0–2 | check_range |

### 5.3 Suppression Threshold

Heartbeat silence threshold = 3 × normal interval
= 3 × 500ms = 1500ms before flagging suppression.
Monitored by suppression_monitor.py polling the
last_seen_timestamp P4 register every 300ms.

---

## 6. P4 Switch — kavachnet_v6.p4

### 6.1 Detection Rules

| Rule | Method | Register/Table | Alert Type |
|------|--------|----------------|------------|
| Forged Source | IP+MAC whitelist table lookup | modbus_source_whitelist | 0x01 |
| Replay | Transaction ID register per source IP | last_transaction_id[256] | 0x02 |
| Suppression | Timestamp register per Unit ID + Python poll | last_seen_timestamp[256] | 0x03 |
| Implausible Value | Per-register value range table | valid_value_range | 0x04 |

### 6.2 Packet Counters (readable via simple_switch_CLI)

```bash
counter_read KavachNetIngress.pkts_forwarded 0
counter_read KavachNetIngress.pkts_dropped 0
```

### 6.3 Parser Constraint

Modbus/TCP header is only parsed when TCP dataOffset == 5
(no TCP options). TCP timestamps must be disabled system-wide:
```bash
sysctl -w net.ipv4.tcp_timestamps=0
```
Done automatically by kavachnet_topo.py for all hosts.

### 6.4 Alert Digest Format (19 bytes)
alert_type : 1 byte (0x01–0x04)
src_mac : 6 bytes
src_ip : 4 bytes
unit_id : 1 byte
function_code : 1 byte
register_address : 2 bytes
value : 2 bytes
transaction_id : 2 bytes

---

## 7. Physical Simulation — SUMO 1.27.1

| Parameter | Value |
|-----------|-------|
| Trains | 3 |
| Routes | A→X→B, B→X→C, A→X→C |
| Train speed | 27.7 m/s (100 km/h) |
| Track sections | 3 |
| Junctions | 1 (T-junction X) |
| Simulation duration | 500 seconds |
| Step length | 0.1 seconds |
| TraCI port | 8813 |

### 7.1 Modbus Bridge

`modbus_bridge.py` translates SUMO TraCI events to real
Modbus/TCP packets sent through the P4 switch to the CIU:

- Train enters section → MSDAC occupancy OCCUPIED (FC 0x03)
- Train exits section → MSDAC occupancy CLEAR (FC 0x03)
- Junction routing decision → OC point command (FC 0x05)
- Signal change → OC signal aspect command (FC 0x05)
- Periodic → MSDAC heartbeat every 500ms regardless of state

Bridge runs in host root namespace (10.0.0.100) to reach
both SUMO (localhost:8813) and CIU (10.0.0.1:5020) through
the P4 switch via the s1-eth1 interface.

---

## 8. Attack Scenarios

Based on NIST attack library (Neema et al. 2020) and
Railway Cyber Range paper (arXiv:2507.01768 Table 1).

| # | Attack | Source | Method | P4 Detection |
|---|--------|--------|--------|--------------|
| 1 | Forged Source / FCI | arXiv AS1 | Attacker sends Modbus from unregistered IP/MAC | modbus_source_whitelist drop |
| 1b | Forged Source / FDI | arXiv AS1 | Attacker impersonates MSDAC to report false occupancy | modbus_source_whitelist drop |
| 2 | Replay | NIST integrity | Capture then retransmit old frame with stale txn ID | last_transaction_id register drop |
| 3 | Suppression | NIST DOS | Drop MSDAC heartbeats silencing device | last_seen_timestamp poll + alert |
| 4a | Implausible Value | arXiv FDI | Inject occupancy value outside 0–1 | valid_value_range drop |
| 4b | Implausible Value | arXiv FDI | Inject point cmd value outside 0x0000/0xFF00 | valid_value_range drop |
| 4c | Implausible Value | arXiv FDI | Inject signal aspect value outside 0–2 | valid_value_range drop |

Demo scripts:
- `attacker`: `attack_demo.py --mode forged_implausible`
- `msdac1`: `attack_demo.py --mode replay`
- `msdac1`: `attack_demo.py --mode suppression`

---

## 9. Control Plane

| Component | File | Role |
|-----------|------|------|
| Alert reasoning | control_plane.py | Generates human-readable alert explanations |
| Alert writer | alert_writer.py | Writes structured alerts to alerts.json |
| Suppression monitor | suppression_monitor.py | Polls P4 timestamp register, detects silence |
| Dashboard server | dashboard/server.py | HTTP server on port 8888, polls alerts.json + P4 counters |
| Dashboard UI | dashboard/index.html | Real-time alert feed, topology, counters |

Alert file: `/home/rajesh/kavachnet/alerts.json`

---

## 10. Detection Metrics (Evaluation Targets)

| Metric | Target | Basis |
|--------|--------|-------|
| True positive rate | ≥95% per attack class | One-sample proportion z-test, α=0.05 |
| False positive rate | ≤5% | 1000 legitimate packet sample |
| Added latency (mean) | <0.5ms | One-sample t-test vs 1ms threshold |
| Added latency (99th pctile) | <1ms | IEC 62443 OT timing budget |

---

## 11. Operational Metrics (NIST-aligned, future work)

Following Neema et al. (2020):
- Average train speed under attack vs normal baseline
- Train waiting time at signals under attack vs normal
- Total distance traveled under attack vs normal
- Metric storage: InfluxDB (planned)
- Operational dashboard: Grafana (planned)

---

## 12. Hardware Deployment (Planned — PYNQ-Z2)

| Item | Detail |
|------|--------|
| Board | TUL PYNQ-Z2 (Xilinx Zynq-7000 SoC) |
| Source | element14 India (1M1-M000127DVB) |
| OS | Ubuntu 20.04 + PYNQ framework |
| Second interface | USB-to-Ethernet adapter (inline operation) |
| Field device nodes | Raspberry Pi 4B × 3 (OpenPLC + Modbus/TCP) |
| Switch | 8-port unmanaged Ethernet |
| P4 program | kavachnet_v6.p4 (no source modification required) |

---

## 13. Known Constraints and Mitigations

| Constraint | Mitigation |
|-----------|------------|
| TCP dataOffset=5 required for Modbus parsing | TCP timestamps disabled on all Mininet hosts |
| suppression_monitor needs root namespace (Thrift) | nsenter used to escape Mininet node namespace |
| Replay detection uses per-connection registers | Persistent connections used in test scripts |
| BMv2 ingress_global_timestamp in microseconds since switch start (not wall clock) | Suppression detection uses value-unchanged-across-polls method |
| Forwarded counter from bridge is approximate | P4 native counter (pkts_forwarded) feeds dashboard directly |

---

## 14. Software Versions

| Component | Version |
|-----------|---------|
| Ubuntu (WSL2) | 22.04 LTS |
| p4c | 1.2.x |
| BMv2 simple_switch | 1.15.x |
| Mininet | 2.3.0 |
| SUMO | 1.27.1 |
| Python | 3.10.x |
| Scapy | 2.5.x |
