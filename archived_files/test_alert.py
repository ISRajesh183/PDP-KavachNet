"""
Test KavachNet alert reasoning module directly.
Simulates what BMv2 would send as a digest.
"""
import sys
sys.path.insert(0, '/home/rajesh/kavachnet')
from control_plane import generate_alert_explanation, print_alert

# Test 1: Forged source attack
# Attacker (MAC 00:00:00:00:00:08) impersonating MSDAC-1 (Unit ID 5)
alert1 = {
    'alert_type':      0x01,
    'src_mac':         0x000000000008,  # attacker MAC
    'src_ip':          (10 << 24) | (0 << 16) | (0 << 8) | 8,  # 10.0.0.8
    'modbus_unit_id':  5,
    'modbus_fc':       0x03,
    'modbus_register': 0x0001,
    'modbus_value':    0x0000,  # false CLEAR when track is OCCUPIED
    'transaction_id':  42,
}

# Test 2: Forged source — attacker impersonating CIU to command OC
alert2 = {
    'alert_type':      0x01,
    'src_mac':         0x000000000008,  # attacker MAC
    'src_ip':          (10 << 24) | (0 << 16) | (0 << 8) | 8,
    'modbus_unit_id':  2,
    'modbus_fc':       0x05,
    'modbus_register': 0x0010,
    'modbus_value':    0xFF00,  # unauthorized REVERSE command
    'transaction_id':  17,
}

print('\n' + '='*70)
print('KavachNet Alert Reasoning Module Test')
print('='*70 + '\n')

print('TEST 1: Forged MSDAC occupancy report (track clear injection)')
exp1 = generate_alert_explanation(alert1)
print_alert(exp1)

print('\nTEST 2: Forged CIU point machine command (unauthorized junction command)')
exp2 = generate_alert_explanation(alert2)
print_alert(exp2)
