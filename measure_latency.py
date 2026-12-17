"""
KavachNet Latency Measurement
Sends 1000 Modbus packets from host (10.0.0.100)
and measures round-trip time to CIU as a latency proxy.
Run from outside Mininet while topology is running.
"""
import socket, struct, time, statistics, sys

CIU_IP, CIU_PORT = '10.0.0.1', 5020
N = 1000
latencies = []

def build_modbus(txn):
    pdu  = struct.pack('>BHH', 0x03, 0x0001, 0x0000)
    mbap = struct.pack('>HHHB', txn, 0, 1+len(pdu), 5)
    return mbap + pdu

print(f'Sending {N} Modbus packets to CIU, measuring RTT...')
print('(RTT ≈ 2x one-way latency through BMv2)')

errors = 0
for i in range(N):
    pkt = build_modbus(i + 1000)
    try:
        s = socket.socket()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(1.0)
        t0 = time.perf_counter()
        s.connect((CIU_IP, CIU_PORT))
        s.send(pkt)
        s.recv(64)
        t1 = time.perf_counter()
        s.close()
        rtt_ms = (t1 - t0) * 1000
        latencies.append(rtt_ms)
    except Exception as e:
        errors += 1
    if (i+1) % 100 == 0:
        print(f'  {i+1}/{N} done...')
    time.sleep(0.005)  # 5ms between packets

if not latencies:
    print('No successful measurements')
    sys.exit(1)

latencies.sort()
n = len(latencies)
p50  = latencies[int(n*0.50)]
p95  = latencies[int(n*0.95)]
p99  = latencies[int(n*0.99)]
mean = statistics.mean(latencies)
sd   = statistics.stdev(latencies)

print(f'\n{"="*50}')
print(f'  KavachNet BMv2 Latency Measurement (RTT)')
print(f'{"="*50}')
print(f'  Packets sent:    {N}')
print(f'  Successful:      {n}')
print(f'  Errors:          {errors}')
print(f'{"─"*50}')
print(f'  Mean RTT:        {mean:.3f} ms')
print(f'  Std deviation:   {sd:.3f} ms')
print(f'  Min:             {latencies[0]:.3f} ms')
print(f'  Max:             {latencies[-1]:.3f} ms')
print(f'  50th pctile:     {p50:.3f} ms')
print(f'  95th pctile:     {p95:.3f} ms')
print(f'  99th pctile:     {p99:.3f} ms')
print(f'{"─"*50}')
print(f'  Est. one-way:    {mean/2:.3f} ms (RTT/2)')
print(f'  Est. 99th 1-way: {p99/2:.3f} ms')
print(f'{"="*50}')

# Save to CSV for statistical analysis
with open('/home/rajesh/kavachnet/latency_results.csv', 'w') as f:
    f.write('packet_id,rtt_ms,oneway_ms\n')
    for i, v in enumerate(latencies):
        f.write(f'{i+1},{v:.4f},{v/2:.4f}\n')
print(f'\nResults saved to latency_results.csv')
