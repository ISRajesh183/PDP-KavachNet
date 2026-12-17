# KavachNet — P4-Programmable Inline OT Security Appliance

**Version:** v6 (kavachnet_v6.p4)
**Platform:** BMv2 simple_switch on Ubuntu 22.04 (WSL2)
**Target hardware:** PYNQ-Z2 (TUL, element14 India)

KavachNet is an inline P4-programmable security appliance for
railway signalling OT networks. It detects and drops four attack
classes in the P4 data plane before malicious Modbus/TCP commands
reach field devices.

---

## Detection Rules

| Rule              | Method                                       | Location           |
|-------------------|----------------------------------------------|--------------------|
| Forged Source     | `modbus_source_whitelist` table (IP+MAC)     | P4 data plane      |
| Replay            | `last_transaction_id` register per source IP | P4 data plane      |
| Suppression       | `last_seen_timestamp` register + Python poll | P4 + control plane |
| Implausible Value | `valid_value_range` table per register       | P4 data plane      |

---

## File Structure

kavachnet/
├── p4/
│ ├── kavachnet_v6.p4 # Final P4 program — all 4 rules
│ └── build/
│   ├── kavachnet_v6.json # Compiled BMv2 target
│   └── kavachnet_v6.p4i # P4 preprocessor output
├── attacks/
│ ├── test_modbus.py # Legitimate traffic test
│ ├── test_replay.py # Replay detection test
│ ├── test_implausible.py # Implausible value test
│ ├── test_forged_source.py # Forged source test
│ └── test_heartbeat.py # Heartbeat suppression test
├── dashboard/
│ ├── index.html # Web UI (port 8888)
│ └── server.py # Dashboard HTTP server
├── sumo/
│ ├── kavachnet.sumocfg # SUMO simulation config
│ ├── kavachnet.net.xml # T-junction railway network
│ └── kavachnet.rou.xml # 3-train route definitions
├── kavachnet_topo.py # Mininet topology + auto rule loading
├── modbus_bridge.py # SUMO TraCI → Modbus TCP bridge
├── modbus_server.py # CIU Modbus server (persistent)
├── attack_demo.py # Full 4-attack demo script
├── suppression_monitor.py # Control plane suppression detector
├── alert_writer.py # Alert file writer for dashboard
├── control_plane.py # Alert reasoning module
├── start_dashboard.sh # Dashboard startup script
├── p4_mininet.py # P4Switch class for Mininet
└── netstat.py # Port check utility (p4_mininet dep)

---

## Prerequisites

```bash
# Verify all installed
p4c --version
simple_switch --version
mn --version
sumo --version
python3 -c "import traci, scapy; print('OK')"
```

TCP timestamps must be disabled (done automatically by topology):
```bash
sudo sysctl -w net.ipv4.tcp_timestamps=0
```

---

## Full Demo — All 4 Terminals

### Terminal 1 — Dashboard
```bash
/home/rajesh/kavachnet/start_dashboard.sh
```
Open browser: http://localhost:8888

### Terminal 2 — SUMO GUI
```bash
sumo-gui -c /home/rajesh/kavachnet/sumo/kavachnet.sumocfg \
         --remote-port 8813
```
Do not press Play yet. Press Ctrl+A to fit view.

### Terminal 3 — Mininet + BMv2 P4 Switch
```bash
sudo mn -c && sudo python3 /home/rajesh/kavachnet/kavachnet_topo.py
```

Inside Mininet CLI:
mininet> sh fuser -k 5020/tcp 2>/dev/null
mininet> ciu python3 /home/rajesh/kavachnet/modbus_server.py /home/rajesh/kavachnet/ciu.log 2>&1 &
mininet> sh sleep 1

### Terminal 4 — Modbus Bridge (SUMO → Mininet)
```bash
python3 /home/rajesh/kavachnet/modbus_bridge.py
```
When Terminal 4 shows `[KavachNet] Connected to SUMO`,
press **Play** in the SUMO GUI window.

---

## Running the Attack Demo

With trains moving in SUMO and bridge running, inside Mininet CLI:

### Attacks 1, 4 (Forged Source + Implausible Value)
Run from attacker node (10.0.0.8 — not whitelisted):
mininet> attacker python3 /home/rajesh/kavachnet/attack_demo.py --mode forged_implausible

### Attack 2 (Replay)
Run from msdac1 node (10.0.0.5 — whitelisted, passes forged check):
mininet> msdac1 python3 /home/rajesh/kavachnet/attack_demo.py --mode replay

### Attack 3 (Suppression)
Run from msdac1 node:
mininet> msdac1 python3 /home/rajesh/kavachnet/attack_demo.py --mode suppression

---

## Individual Rule Tests

```bash
# Run from inside Mininet

# Legitimate traffic through P4 switch
msdac1 python3 /home/rajesh/kavachnet/attacks/test_modbus.py

# Replay detection (checks CIU log for txn gap)
msdac1 python3 /home/rajesh/kavachnet/attacks/test_replay.py

# Implausible value detection
msdac1 python3 /home/rajesh/kavachnet/attacks/test_implausible.py
```

---

## Verifying Detection

After running attack demo, check CIU log:
```bash
cat /home/rajesh/kavachnet/ciu.log
```
Attack packets should be absent from the log.

Check P4 register state via BMv2 CLI:
```bash
echo "register_read KavachNetIngress.last_transaction_id 5" | \
    simple_switch_CLI --thrift-port 9090

echo "register_read KavachNetIngress.last_seen_timestamp 5" | \
    simple_switch_CLI --thrift-port 9090
```

---

## Mininet Node Map

| Node     | IP         | MAC               | Modbus Unit ID | Role                              |
|----------|------------|-------------------|----------------|-----------------------------------|
| ciu      | 10.0.0.1   | 00:00:00:00:00:01 | 1              | Central Interlocking Unit         |
| oc1      | 10.0.0.2   | 00:00:00:00:00:02 | 2              | Object Controller (Points A)      |
| oc2      | 10.0.0.3   | 00:00:00:00:00:03 | 3              | Object Controller (Points B)      |
| oc3      | 10.0.0.4   | 00:00:00:00:00:04 | 4              | Object Controller (Signals)       |
| msdac1   | 10.0.0.5   | 00:00:00:00:00:05 | 5              | Axle Counter (track_A_X)          |
| msdac2   | 10.0.0.6   | 00:00:00:00:00:06 | 6              | Axle Counter (track_X_B/C)        |
| vdu      | 10.0.0.7   | 00:00:00:00:00:07 | 7              | Visual Display Unit               |
| attacker | 10.0.0.8   | 00:00:00:00:00:08 | —              | Attack injector (not whitelisted) |
| host     | 10.0.0.100 | 00:15:5d:e4:12:ae | —              | Host (bridge entry point)         |

---

## Register Map

| Register             | Address | Valid Values     | Detection Rule    |
|----------------------|---------|------------------|-------------------|
| track_A_X occupancy  | 0x0001  | 0–1              | Implausible Value |
| track_X_B occupancy  | 0x0002  | 0–1              | Implausible Value |
| track_X_C occupancy  | 0x0003  | 0–1              | Implausible Value |
| junction_X point cmd | 0x0010  | 0x0000 or 0xFF00 | Implausible Value |
| junction_X point cfm | 0x0011  | 0x0000 or 0xFF00 | Implausible Value |
| signal_A aspect      | 0x0020  | 0–2              | Implausible Value |
| signal_B aspect      | 0x0021  | 0–2              | Implausible Value |
| signal_C aspect      | 0x0022  | 0–2              | Implausible Value |

---

## Compiling P4 Program

```bash
cd /home/rajesh/kavachnet/p4
p4c --target bmv2 --arch v1model \
    --output build/ \
    kavachnet_v6.p4
```

---

## Hardware Deployment (PYNQ-Z2)

The same `kavachnet_v6.p4` compiles to the PYNQ-Z2 target
without source modification. PYNQ-Z2 requires a USB-to-Ethernet
adapter for the second network interface (inline operation).

---

## Packet Capture (Wireshark)

To capture Modbus traffic during demo, run in a separate terminal
after Mininet is started:

```bash
/home/rajesh/kavachnet/start_capture.sh
```

Then run attacks normally. Stop capture with Ctrl+C.

Open in Wireshark on Windows:
\wsl$\Ubuntu\home\rajesh\kavachnet\capture.pcap


**What to look for in Wireshark:**
- Filter: `tcp.port == 5020` — shows all Modbus traffic
- Legitimate packets: complete TCP handshake + data
- Forged/implausible attack packets: TCP SYN visible
  but no data packets reach CIU (dropped by P4 inline)
- Replay attack: txn=500 appears once, second attempt
  has TCP handshake but no Modbus data forwarded
- Use Wireshark filter `modbus` to decode Modbus fields

---

## Known Constraints

- **TCP timestamps must be disabled** for P4 Modbus parsing
  (dataOffset=5 required). Done automatically by kavachnet_topo.py.
- **Suppression monitor** runs in root network namespace via nsenter
  (needs Thrift access on localhost:9090).
- **Replay detection** uses per-new-connection registers. Each new
  TCP connection resets the transaction ID context — this is by design
  for testbed use and matches real Modbus client behavior.
- **SUMO simulation** must be started before modbus_bridge.py.
  Bridge waits up to 60s for SUMO TraCI connection.

---
