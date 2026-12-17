"""
KavachNet Replay Attack Test

Run from the legitimate MSDAC-1 Mininet host:

mininet> msdac1 python3 /home/rajesh/kavachnet/test_replay.py

The first packet establishes a legitimate transaction ID.
The second packet reuses the same transaction ID and should
be detected by KavachNet as a replay attack and dropped.
"""

import socket
import struct
import time


CIU_IP = '10.0.0.1'
CIU_PORT = 5020


def build_modbus_packet(transaction_id, unit_id,
                        function_code, register_address,
                        value):

    pdu = struct.pack(
        '>BHH',
        function_code,
        register_address,
        value
    )

    mbap = struct.pack(
        '>HHHB',
        transaction_id,
        0,
        1 + len(pdu),
        unit_id
    )

    return mbap + pdu


def send_packet(transaction_id, description):

    packet = build_modbus_packet(
        transaction_id=transaction_id,
        unit_id=5,
        function_code=0x03,
        register_address=0x0001,
        value=0x0001
    )

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(3.0)

        sock.connect(
            (CIU_IP, CIU_PORT)
        )

        sock.sendall(packet)

        sock.close()

        print(f'[SENT] {description}')
        print(
            f'       txn={transaction_id} '
            f'unit=5 '
            f'fc=0x03 '
            f'reg=0x0001 '
            f'val=0x0001'
        )

    except Exception as e:

        print(
            f'[ERROR] {description}: {e}'
        )


if __name__ == '__main__':

    print('=' * 65)
    print('KavachNet Replay Attack Test')
    print('=' * 65)

    transaction_id = 100

    print('\n[STEP 1] Sending legitimate Modbus packet')

    send_packet(
        transaction_id,
        'Legitimate MSDAC-1 occupancy report'
    )

    time.sleep(1)

    print('\n[STEP 2] Replaying the same Modbus packet')
    print(
        'Expected result: KavachNet detects replay '
        'and drops the packet'
    )

    send_packet(
        transaction_id,
        'REPLAY of previous MSDAC-1 packet'
    )

    print('\n' + '=' * 65)
    print('Replay test complete')
    print('Check the CIU log and control-plane alerts.')
    print('=' * 65)
