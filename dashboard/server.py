import json
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
import os

ALERT_FILE = '/home/rajesh/kavachnet/alerts.json'
PORT       = 8888

state      = {'alerts': [], 'stats': {'forwarded': 0, 'attacks': 0, 'dropped': 0}}
state_lock = threading.Lock()
seen_keys  = set()

def read_p4_counter(counter_name):
    """Read BMv2 counter via simple_switch_CLI."""
    import subprocess
    cmd = (f'echo "counter_read {counter_name} 0" | '
           f'simple_switch_CLI --thrift-port 9090')
    try:
        r = subprocess.run(cmd, shell=True,
                          capture_output=True, text=True,
                          timeout=2)
        for line in r.stdout.split('\n'):
            # BMv2 format: "name[0]= (NNN bytes, MMM packets)"
            if 'packets)' in line and 'bytes,' in line:
                try:
                    # extract number before " packets)"
                    pkts = line.split('packets)')[0]
                    pkts = pkts.split(',')[-1].strip()
                    return int(pkts)
                except:
                    pass
            # fallback: "packets=NNN" format
            if 'packets=' in line:
                try:
                    pkts = line.split('packets=')[1]
                    pkts = pkts.split(',')[0].strip()
                    return int(pkts)
                except:
                    pass
    except:
        pass
    return None

def poll_p4_counters():
    """Poll P4 forwarded/dropped counters every second."""
    while True:
        fwd = read_p4_counter(
            'KavachNetIngress.pkts_forwarded')
        drp = read_p4_counter(
            'KavachNetIngress.pkts_dropped')
        if fwd is not None or drp is not None:
            with state_lock:
                if fwd is not None:
                    state['stats']['forwarded'] = fwd
                if drp is not None:
                    state['stats']['dropped'] = drp
        lat = measure_latency_sample()
        if lat is not None:
            with state_lock:
                state['stats']['latency_ms'] = lat
        time.sleep(1.0)

def measure_latency_sample():
    """Quick single-packet RTT measurement for live display."""
    import socket, struct, time
    try:
        pkt = struct.pack('>HHHBBHH',
                          9999, 0, 6, 5, 0x03, 0x0001, 0x0000)
        s = socket.socket()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(0.5)
        t0 = time.perf_counter()
        s.connect(('10.0.0.1', 5020))
        s.send(pkt)
        s.recv(64)
        t1 = time.perf_counter()
        s.close()
        return round((t1-t0)*1000/2, 3)  # one-way ms
    except:
        return None

def load_alerts():
    while True:
        try:
            if os.path.exists(ALERT_FILE):
                with open(ALERT_FILE) as f:
                    data = json.load(f)
                with state_lock:
                    for a in data.get('alerts', []):
                        key = (a['timestamp'], a['alert_type'])
                        if key not in seen_keys:
                            seen_keys.add(key)
                            state['alerts'].insert(0, a)
                    # attacks = number of unique alerts seen
                    state['stats']['attacks'] = len(state['alerts'])
        except Exception:
            pass
        time.sleep(0.5)

class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args): pass

    def do_GET(self):
        if self.path == '/':
            self.serve_file('index.html', 'text/html')
        elif self.path == '/alerts':
            self.serve_alerts()
        else:
            self.send_error(404)

    def serve_file(self, filename, content_type):
        filepath = os.path.join(os.path.dirname(__file__), filename)
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', len(content))
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            self.send_error(404)

    def serve_alerts(self):
        with state_lock:
            data = json.dumps({
                'alerts': state['alerts'],
                'stats':  state['stats']
            }, default=str).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Content-Length', len(data))
        self.end_headers()
        self.wfile.write(data)

def run():
    t = threading.Thread(target=load_alerts, daemon=True)
    t.start()
    t2 = threading.Thread(target=poll_p4_counters, daemon=True)
    t2.start()
    server = HTTPServer(('0.0.0.0', PORT), DashboardHandler)
    print(f'KavachNet Dashboard: http://localhost:{PORT}')
    server.serve_forever()

if __name__ == '__main__':
    run()
