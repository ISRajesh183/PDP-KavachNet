# Testbed Specification
Version 1.0 — July 27 2026

## 1. Railway Network Topology (from RDSO/SPN/203/2011)
- Architecture: 2-out-of-2 hardware with hot standby (we simulate primary only)
- OFC ring topology: confirmed — CIU to OCs on ring basis with standby fibres (RDSO 8.4.4)
- Max functions per OC: 32 (RDSO 8.4.5)
- OC independence: confirmed — failure of one OC does not affect others (RDSO 8.4.7)
- Failsafe: all outputs go to safe state on communication failure (RDSO 8.4.4)
- NMS: network monitoring system required for OFC failure detection (RDSO 8.4.4)
- VDU: hot standby pair, connected to CIU via OFC (RDSO 8.5.1)
- VDU software: SIL2 general, SIL4 for safety functions (RDSO 8.5.8)
- Application software: station-specific, password protected, stored in ROM (RDSO 8.3.1)
- Number of stations modeled: 3 (Station A, Station B, Station C)
- Number of track sections: 3 (A→Junction, Junction→B, Junction→C)
- Number of junctions: 1 (Junction X)

## 2. Node Types and Count (per station, finalized)
- CIU: 1 primary (hot standby exists, not simulated)
- OC: 3 (justified — typical small-medium yard, each OC handles up to 32 functions: OC-1 points group A, OC-2 points group B, OC-3 signals group)
- MSDAC: 2 (one per track section boundary pair — 2 track sections = 2 MSDAC units)
- VDU: 1 active (hot standby exists, not simulated)
- Data Logger: 1
- HMI/SCADA server: 1 (supervision network layer, cyber range paper Figure 1)
- Attacker node: 1
Total simulated nodes: 10

## 3. Network Layers (from cyber range paper Figure 1)
- Layer 1 — Corporate/IT network: out of scope
- Layer 2 — SCADA/supervision network: HMI, historian server, maintenance computers — Modbus TCP confirmed (cyber range paper Figure 1, Table 1)
- Layer 3 — Production/OT network: CIU, OCs, MSDAC axle counters — Modbus TCP confirmed (cyber range paper Figure 1) — P4 switch sits here
- Layer 4 — Physical simulation: SUMO train movement

## 4. Protocol
- Modbus/TCP: confirmed for both supervision and production networks (cyber range paper Figure 1, Table 1 AS1)
- FCI attack confirmed to use Modbus TCP coil control commands to PLC (cyber range paper Table 1 AS1) — directly maps to our forged command attack on OC

## 5. Message Types and Timing
- MSDAC → CIU: section occupancy report
  Function code: 03 (Read Holding Registers)
  Register: section_occupancy_register per track section
  Values: 0=clear, 1=occupied
  Interval: 500ms heartbeat + immediate on state change
  (justified default pending RDSO/SPN/176 confirmation)

- CIU → OC: point machine command
  Function code: 05 (Write Single Coil)
  Register: point_command_register per OC
  Values: 0=Normal, 1=Reverse
  Polling cycle: 100ms
  (typical for safety-critical OT, within RDSO failsafe requirement)

- OC → CIU: point machine confirmation
  Function code: 03 (Read Holding Registers)
  Register: point_status_register per OC
  Values: 0=Normal locked, 1=Reverse locked
  Expected within: 3000ms of command
  (physical point machine mechanical movement time)

- CIU → OC: signal aspect command
  Function code: 05 (Write Single Coil)
  Register: signal_aspect_register per OC
  Values: 0=Red, 1=Yellow, 2=Green

- Heartbeat silence threshold: 3x normal interval
  = 1500ms before flagging suppression attack

## 6. SUMO Network (physical layer)
- Reference scale: cyber range paper — 10 trains, 4 tracks
- Our scale: 3 trains, 2 tracks (simplified, sufficient for all attack scenarios)
- Track sections: 3 (A→Junction, Junction→B, Junction→C)
- Junction count: 1 (Junction X)
- Train routes:
  Route 1: Station A → Junction X → Station B
  Route 2: Station B → Junction X → Station C
  Route 3: Station A → Junction X → Station C
- Train speed: 27.7 m/s (100 km/h, typical Indian Railways)
- Simulation duration: 200 seconds (matching NIST paper)

## 7. OMNeT++ Network (cyber layer)
- Protocol: Modbus/TCP
- Topology: OFC ring — CIU → OC-1 → OC-2 → OC-3 → back to CIU, with MSDAC units on dedicated links
- Node IDs mapped to Modbus Unit IDs:
  - CIU:         Unit ID 1
  - OC-1:        Unit ID 2
  - OC-2:        Unit ID 3
  - OC-3:        Unit ID 4
  - MSDAC-1:     Unit ID 5
  - MSDAC-2:     Unit ID 6
  - VDU:         Unit ID 7
  - HMI/SCADA:   Unit ID 8
  - Data Logger: Unit ID 9
  - Attacker:    Unit ID 10
- Link parameters:
  - OFC links: latency 0.1ms, bandwidth 100Mbps, loss 0%
  - Attack injection: from attacker node on any link

## 8. P4 Switch Placement
- Sits inline between CIU (Unit ID 1) and all OC/MSDAC nodes in OMNeT++ network
- Every Modbus packet from CIU to OC and MSDAC to CIU passes through BMv2
- VDU and Data Logger connect on CIU side of switch
- Control plane reasoning module runs alongside BMv2
- Dashboard separate from VDU display

## 9. Attack Scenarios
Mapped from NIST attack library + cyber range paper:

Attack 1 — Replay
  Source: NIST (delay/integrity), cyber range paper (FDI)
  Target: MSDAC → CIU occupancy report
  Method: capture and retransmit old occupancy report
  P4 detection: transaction ID tracking per Unit ID,
  flag repeated or stale transaction IDs

Attack 2 — Forged Source (FCI)
  Source: cyber range paper Table 1 AS1 (FCI via Modbus TCP coil control commands)
  Target: attacker → OC (impersonating CIU)
  Method: send Write Single Coil command from unregistered source IP/MAC
  P4 detection: registered source table per Unit ID, drop mismatched source

Attack 3 — Suppression (DOS)
  Source: NIST (DOS, delay attacks)
  Target: MSDAC → CIU heartbeat
  Method: drop or delay MSDAC occupancy reports
  P4 detection: heartbeat timestamp tracking per Unit ID, flag silence beyond 1500ms threshold

Attack 4 — Implausible Value (FDI)
  Source: cyber range paper (FDI), NIST (integrity)
  Target: MSDAC → CIU occupancy report values
  Method: inject physically impossible register values
  P4 detection: valid range table per register address, flag values outside configured bounds

Attack 5 — MITM
  Source: cyber range paper
  Target: CIU ↔ OC command/confirmation exchange
  Method: intercept and modify point machine commands
  P4 detection: combination of forged source + implausible value rules catches modified commands (full MITM correlation handled in control plane)

## 10. Detection Metrics
Security metrics (our contribution):
  - True positive rate target: >95%
  - False positive rate target: <5%
  - Added latency per packet through BMv2: <1ms

NIST operational metrics (impact measurement):
  - Average train speed under attack vs normal
  - Train waiting time at signals under attack vs normal
  - Total distance traveled under attack vs normal

## 11. Simulation Analyzer Stack (following NIST)
- Metrics storage: InfluxDB
- Operational dashboard: Grafana (NIST-aligned)
- Security alert dashboard: custom UI
- Real-time visualization: both dashboards update live during simulation

## 12. HIL Extension (future work, from NIST)
- NIST implementation: Beaglebone Black boards, 100Mbps Ethernet, CAN bus, ZeroMQ, SocketCAN
- Our planned equivalent: Raspberry Pi OC nodes
- Not required for core year-1 deliverable

## 13. References
- RDSO/SPN/203/2011 — EI specification, node specs, OFC topology, VDU specs, failsafe requirements
- Railway Cyber Range — arxiv 2507.01768 (2025) — network layer architecture, Modbus TCP confirmation, attack scenarios AS1-AS5, FCI/FDI definitions
- NIST Railway Testbed — Neema et al. 2020 — SUMO+OMNeT++Veins toolchain, attack library (DOS/integrity/corruption/delay), metrics framework, HIL testbed architecture
