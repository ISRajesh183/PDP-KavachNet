"""
KavachNet Alert Writer
Writes alerts to JSON file that the dashboard server reads.
Call write_alert() from anywhere to push an alert to the dashboard.
"""
import json
import os
import threading
import time
from control_plane import generate_alert_explanation

ALERT_FILE = '/home/rajesh/kavachnet/alerts.json'

_lock  = threading.Lock()
_state = {
    'alerts': [],
    'stats': {
        'forwarded': 0,
        'attacks':   0,
        'dropped':   0,
    }
}

def write_alert(alert_dict):
    """Generate explanation and write to dashboard file."""
    explanation = generate_alert_explanation(alert_dict)
    with _lock:
        _state['alerts'].append(explanation)
        _state['stats']['attacks']  += 1
        _state['stats']['dropped']  += 1
        _save()
    return explanation

def increment_forwarded():
    with _lock:
        _state['stats']['forwarded'] += 1
        _save()

def _save():
    with open(ALERT_FILE, 'w') as f:
        json.dump(_state, f)

def init():
    """Initialize clean alert file."""
    with _lock:
        _state['alerts'] = []
        _state['stats']  = {
            'forwarded': 0, 'attacks': 0, 'dropped': 0}
        _save()

if __name__ == '__main__':
    # Test: write a sample forged source alert
    init()
    test_alert = {
        'alert_type':      0x01,
        'src_mac':         0x000000000008,
        'src_ip':          (10 << 24) | 8,
        'modbus_unit_id':  5,
        'modbus_fc':       0x03,
        'modbus_register': 0x0001,
        'modbus_value':    0x0000,
        'transaction_id':  42,
    }
    exp = write_alert(test_alert)
    print(f'Alert written: {exp["summary"]}')
    print(f'Check dashboard at http://localhost:8888')
