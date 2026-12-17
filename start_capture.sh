# KavachNet Packet Capture
# Run from outside Mininet after topology is up
# Captures all Modbus traffic on CIU-facing switch port

OUTFILE="/home/rajesh/kavachnet/capture.pcap"
rm -f "$OUTFILE"

echo "Starting packet capture on s1-eth1 (CIU port)..."
echo "Output: $OUTFILE"
echo "Open in Wireshark: \\\\wsl\$\\Ubuntu\\home\\rajesh\\kavachnet\\capture.pcap"
echo "Press Ctrl+C to stop capture"
echo ""

# Capture on the switch port facing the CIU
# Filter: port 5020 (Modbus) or all traffic for full view
tcpdump -i s1-eth1 \
    -w "$OUTFILE" \
    -v \
    port 5020 \
    2>&1

echo "Capture saved to $OUTFILE"
