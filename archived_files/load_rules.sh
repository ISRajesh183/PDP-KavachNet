# Load forwarding rules into BMv2 after startup
# Waits for Thrift port to be ready then loads rules

echo "Waiting for BMv2 Thrift port..."
while ! nc -z localhost 9090 2>/dev/null; do
    sleep 0.5
done
echo "BMv2 ready, loading forwarding rules..."

simple_switch_CLI --thrift-port 9090 << 'RULES'
# Add MAC-based forwarding table entries
# Maps each host MAC to its switch port
table_add MyIngress.mac_forward forward 00:00:00:00:00:01 => 1
table_add MyIngress.mac_forward forward 00:00:00:00:00:02 => 2
table_add MyIngress.mac_forward forward 00:00:00:00:00:03 => 3
table_add MyIngress.mac_forward forward 00:00:00:00:00:04 => 4
table_add MyIngress.mac_forward forward 00:00:00:00:00:05 => 5
table_add MyIngress.mac_forward forward 00:00:00:00:00:06 => 6
table_add MyIngress.mac_forward forward 00:00:00:00:00:07 => 7
table_add MyIngress.mac_forward forward 00:00:00:00:00:08 => 8
RULES
echo "Rules loaded."

