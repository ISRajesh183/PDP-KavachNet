"""
KavachNet Heartbeat Generator

Sends periodic Modbus heartbeat packets from MSDAC-1.

Stop with Ctrl+C to simulate heartbeat suppression.
Restart it to simulate heartbeat recovery.
"""

import socket
import struct
import time


CIU_IP = '10.0.0.1'
CIU_PORT = 5020

HEARTBEAT_INTERVAL = 0.5


def build_modbus_packet(
    transaction_id,
    unit_id,
    function_code,
    register_address,
    value
):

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


def send_heartbeat(transaction_id):

    packet = build_modbus_packet(
        transaction_id=transaction_id,
        unit_id=5,
        function_code=0x03,
        register_address=0x0001,
        value=0x0000
    )

    sock = None

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(2.0)

        sock.connect(
            (CIU_IP, CIU_PORT)
        )

        sock.sendall(packet)

        print(
            f'[HEARTBEAT] '
            f'txn={transaction_id} '
            f'unit=5 '
            f'MSDAC-1 alive'
        )

    except Exception as e:

        print(
            f'[ERROR] Heartbeat failed: {e}'
        )

    finally:

        if sock:

            sock.close()


def main():

    print('=' * 65)
    print('KavachNet MSDAC-1 Heartbeat Generator')
    print('=' * 65)

    print(
        f'Sending heartbeat every '
        f'{HEARTBEAT_INTERVAL} seconds'
    )

    print(
        'Press Ctrl+C to stop heartbeats '
        'and simulate suppression.'
    )

    print('=' * 65)

    transaction_id = 1000

    try:

        while True:

            send_heartbeat(
                transaction_id
            )

            transaction_id = (
                transaction_id % 65535
            ) + 1

            time.sleep(
                HEARTBEAT_INTERVAL
            )

    except KeyboardInterrupt:

        print()
        print(
            '[HEARTBEAT STOPPED] '
            'MSDAC-1 heartbeat suppression simulated'
        )


if __name__ == '__main__':
    main()
