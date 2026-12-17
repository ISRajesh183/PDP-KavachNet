"""
KavachNet Suppression Monitor
Polls BMv2 last_seen_timestamp register.
BMv2 ingress_global_timestamp is in microseconds since switch start
— NOT wall clock time. So we detect suppression by checking if
the register value is UNCHANGED across consecutive polls.
If unchanged for > threshold_ms of real elapsed time → suppression.
"""
import subprocess, time, sys, os
sys.path.insert(0, '/home/rajesh/kavachnet')

THRESHOLD_MS  = 1500
POLL_INTERVAL = 0.3
THRIFT_PORT   = 9090

UNIT_NAMES = {
    1:'CIU', 2:'OC-1', 3:'OC-2', 4:'OC-3',
    5:'MSDAC-1', 6:'MSDAC-2', 7:'VDU',
}
MONITORED = [5, 6]

def read_register(index):
    cmd = (f'echo "register_read '
           f'KavachNetIngress.last_seen_timestamp {index}" | '
           f'simple_switch_CLI --thrift-port {THRIFT_PORT}')
    try:
        r = subprocess.run(cmd, shell=True,
                          capture_output=True, text=True,
                          timeout=2)
        for line in r.stdout.split('\n'):
            if 'last_seen_timestamp' in line and '=' in line:
                return int(line.split('=')[1].strip())
    except:
        pass
    return None

def write_suppression_alert(unit_id, silence_ms):
    try:
        from alert_writer import write_alert
        exp = write_alert({
            'alert_type':      0x03,
            'src_mac':         0,
            'src_ip':          0,
            'modbus_unit_id':  unit_id,
            'modbus_fc':       0,
            'modbus_register': 0,
            'modbus_value':    0,
            'transaction_id':  0,
        })
        print(f'[SUPPRESSION ✓] {exp["summary"]}')
        print(f'[SUPPRESSION]   Silent for {silence_ms:.0f}ms '
              f'> {THRESHOLD_MS}ms threshold')
        print(f'[ACTION]        {exp["action"]}')
        sys.stdout.flush()
        return True
    except Exception as e:
        print(f'[SUPPRESSION ERROR] {e}')
        sys.stdout.flush()
        return False

def monitor(max_alerts=1, verbose=True):
    if verbose:
        print(f'[Monitor] Suppression monitor started — '
              f'threshold={THRESHOLD_MS}ms', flush=True)

    # Wait for at least one heartbeat to populate registers
    if verbose:
        print('[Monitor] Waiting for initial heartbeat...', flush=True)

    last_values   = {u: None for u in MONITORED}
    silence_since = {u: None for u in MONITORED}
    alerted       = set()
    alerts_written = 0

    # Wait up to 15s for register to be non-zero
    for _ in range(50):
        for uid in MONITORED:
            v = read_register(uid)
            if v and v > 0:
                last_values[uid] = v
        if any(v is not None for v in last_values.values()):
            if verbose:
                populated = [u for u,v in last_values.items()
                             if v is not None]
                print(f'[Monitor] Register populated for '
                      f'units {populated}', flush=True)
            break
        time.sleep(0.3)
    else:
        if verbose:
            print('[Monitor] WARNING: No heartbeat detected '
                  'in 15s — is bridge running?', flush=True)

    # Main loop — detect unchanged value across polls
    while alerts_written < max_alerts:
        now = time.time()

        for uid in MONITORED:
            if uid in alerted:
                continue
            if last_values[uid] is None:
                continue

            v = read_register(uid)
            if v is None:
                continue

            if v != last_values[uid]:
                # Value changed — device is alive, reset timer
                if silence_since[uid] is not None:
                    if verbose:
                        print(f'[Monitor] Unit {uid} resumed '
                              f'heartbeat', flush=True)
                silence_since[uid] = None
                last_values[uid]   = v
            else:
                # Value unchanged — device may be silent
                if silence_since[uid] is None:
                    silence_since[uid] = now
                    if verbose:
                        print(f'[Monitor] Unit {uid} timestamp '
                              f'frozen — starting timer', flush=True)
                else:
                    elapsed_ms = (now - silence_since[uid]) * 1000
                    if verbose and elapsed_ms > 200:
                        device = UNIT_NAMES.get(uid, f'Unit{uid}')
                        print(f'[Monitor] {device}: silent '
                              f'{elapsed_ms:.0f}ms', flush=True)

                    if elapsed_ms > THRESHOLD_MS:
                        device = UNIT_NAMES.get(uid, f'Unit{uid}')
                        print(f'\n[Monitor] SUPPRESSION DETECTED: '
                              f'{device} silent {elapsed_ms:.0f}ms',
                              flush=True)
                        if write_suppression_alert(uid, elapsed_ms):
                            alerted.add(uid)
                            alerts_written += 1

        time.sleep(POLL_INTERVAL)

    if verbose:
        print('[Monitor] Done.', flush=True)

if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--max-alerts', type=int, default=10)
    p.add_argument('--quiet', action='store_true')
    args = p.parse_args()
    monitor(max_alerts=args.max_alerts,
            verbose=not args.quiet)
