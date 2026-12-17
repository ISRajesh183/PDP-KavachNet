"""
Test Modbus packet flow through P4 switch.
Run from msdac1 node inside Mininet:
  msdac1 python3 /home/rajesh/kavachnet/test_modbus.py
"""
import socket
import struct
import time

def send_modbus(host, port, unit_id, fc, reg, val, description):
    if not hasattr(send_modbus, "_tid"):
        send_modbus._tid = 1
    tid = send_modbus._tid
    send_modbus._tid += 1
    pdu  = struct.pack('>BHH', fc, reg, val)
    mbap = struct.pack('>HHHB', tid, 0, 1 + len(pdu), unit_id)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect((host, port))
        s.send(mbap + pdu)
        s.close()
        print(f'[SENT] {description}')
        print(f'       unit={unit_id} fc={fc:#04x} '
              f'reg={reg:#06x} val={val:#06x} → {host}:{port}')
    except Exception as e:
        print(f'[ERROR] {description}: {e}')

if __name__ == '__main__':
    CIU_IP   = '10.0.0.1'
    CIU_PORT = 5020

    print('KavachNet Modbus test — sending packets through P4 switch')
    print('-' * 60)

    # Test 1: MSDAC occupancy report — track_A_X OCCUPIED
    send_modbus(CIU_IP, CIU_PORT,
                unit_id=5, fc=0x03,
                reg=0x0001, val=0x0001,
                description='MSDAC-1 reports track_A_X OCCUPIED')
    time.sleep(0.5)

    # Test 2: MSDAC occupancy report — track_A_X CLEAR
    send_modbus(CIU_IP, CIU_PORT,
                unit_id=5, fc=0x03,
                reg=0x0001, val=0x0000,
                description='MSDAC-1 reports track_A_X CLEAR')
    time.sleep(0.5)

    # Test 3: OC point machine command — junction NORMAL
    send_modbus(CIU_IP, CIU_PORT,
                unit_id=2, fc=0x05,
                reg=0x0010, val=0x0000,
                description='CIU commands junction X NORMAL')
    time.sleep(0.5)

    # Test 4: OC point confirmation — junction REVERSE
    send_modbus(CIU_IP, CIU_PORT,
                unit_id=2, fc=0x03,
                reg=0x0011, val=0xFF00,
                description='OC-1 confirms junction X REVERSE')
    time.sleep(0.5)

    # Test 5: Signal aspect command — signal A RED
    send_modbus(CIU_IP, CIU_PORT,
                unit_id=4, fc=0x05,
                reg=0x0020, val=0x0000,
                description='CIU sets signal A RED')

    print('-' * 60)
    print('All test packets sent. Check CIU terminal for receipts.')

