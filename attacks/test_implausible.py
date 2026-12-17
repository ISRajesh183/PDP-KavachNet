"""Test implausible value detection — v5"""
import socket, struct, time, sys
sys.path.insert(0, '/home/rajesh/kavachnet')

CIU_IP, CIU_PORT = '10.0.0.1', 5020

def send(txn, uid, fc, reg, val, desc):
    pdu  = struct.pack('>BHH', fc, reg, val)
    mbap = struct.pack('>HHHB', txn, 0, 1+len(pdu), uid)
    try:
        s = socket.socket()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(2)
        s.connect((CIU_IP, CIU_PORT))
        s.send(mbap+pdu)
        s.recv(256)
        s.close()
        print(f'[PASSED] {desc}')
        return True
    except:
        print(f'[BLOCKED] {desc}')
        return False

print('='*55)
print('Implausible Value Detection Test — v5')
print('='*55)

# Legitimate packets (should pass)
send(200, 5, 0x03, 0x0001, 0x0001,
     'MSDAC-1 track OCCUPIED (val=1, valid 0-1)')
time.sleep(0.3)
send(201, 5, 0x03, 0x0001, 0x0000,
     'MSDAC-1 track CLEAR (val=0, valid 0-1)')
time.sleep(0.3)
send(202, 2, 0x05, 0x0010, 0x0000,
     'Junction NORMAL (val=0x0000, valid binary)')
time.sleep(0.3)
send(203, 2, 0x05, 0x0010, 0xFF00,
     'Junction REVERSE (val=0xFF00, valid binary)')
time.sleep(0.3)

# Attack packets (should be blocked)
send(204, 5, 0x03, 0x0001, 0x0099,
     'IMPLAUSIBLE: occupancy val=0x99 (valid 0-1)')
time.sleep(0.3)
send(205, 2, 0x05, 0x0010, 0x1234,
     'IMPLAUSIBLE: point cmd val=0x1234 (only 0/FF00 valid)')
time.sleep(0.3)
send(206, 4, 0x05, 0x0020, 0x0005,
     'IMPLAUSIBLE: signal aspect=5 (valid 0-2)')

print('='*55)
print('Check CIU log: legit packets should appear, blocked should not')
