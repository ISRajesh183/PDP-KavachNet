#!/bin/bash
# Dual capture: attacker port + CIU port
# Shows attacker attempting packets vs nothing reaching CIU

rm -f /home/rajesh/kavachnet/capture_ciu.pcap
rm -f /home/rajesh/kavachnet/capture_attacker.pcap

echo "Starting dual capture..."
echo "  s1-eth1 (CIU port)     → capture_ciu.pcap"
echo "  s1-eth8 (Attacker port) → capture_attacker.pcap"
echo "Press Ctrl+C to stop"

tcpdump -i s1-eth1 -w /home/rajesh/kavachnet/capture_ciu.pcap \
    port 5020 &
PID1=$!

tcpdump -i s1-eth8 -w /home/rajesh/kavachnet/capture_attacker.pcap \
    port 5020 &
PID2=$!

trap "kill $PID1 $PID2 2>/dev/null; echo 'Capture stopped'" INT
wait
