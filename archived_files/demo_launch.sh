# KavachNet Integrated Demo Launcher
# Opens all components in separate terminals

echo "========================================"
echo "  KavachNet Integrated Demo Launcher"
echo "========================================"
echo ""

# Clean up
sudo mn -c 2>/dev/null
pkill -f simple_switch 2>/dev/null
pkill -f modbus_server 2>/dev/null
pkill -f modbus_bridge 2>/dev/null
pkill -f "server.py" 2>/dev/null
rm -f /tmp/kavachnet_alerts.json
rm -f /tmp/bmv2-*-notifications.ipc
rm -f /tmp/p4s.*.log

echo "Starting KavachNet Dashboard (http://localhost:8888)..."
python3 /home/rajesh/kavachnet/dashboard/server.py &
DASHBOARD_PID=$!
sleep 1

echo "Starting SUMO GUI..."
sumo-gui -c /home/rajesh/kavachnet/sumo/kavachnet.sumocfg \
    --remote-port 8813  &
SUMO_PID=$!
sleep 2

echo "Starting Mininet + BMv2 P4 Switch..."
echo "(This will open an interactive Mininet CLI)"
echo ""
echo "Once Mininet CLI appears, run:"
echo "  mininet> sh python3 /home/rajesh/kavachnet/alert_writer.py --init &"
echo "  mininet> ciu python3 /home/rajesh/kavachnet/modbus_server.py > /tmp/ciu.log 2>&1 &"
echo "  mininet> sh sleep 2"
echo ""
echo "Then open browser: http://localhost:8888"
echo ""
echo "To run normal traffic:"
echo "  mininet> msdac1 python3 /home/rajesh/kavachnet/modbus_bridge.py &"
echo ""
echo "To demo attack:"
echo "  mininet> attacker python3 /home/rajesh/kavachnet/attack_demo.py"
echo ""

sudo python3 /home/rajesh/kavachnet/kavachnet_topo.py

# Cleanup on exit
kill $DASHBOARD_PID 2>/dev/null
kill $SUMO_PID 2>/dev/null
echo "Demo stopped."
