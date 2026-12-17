
"""
KavachNet Modbus/TCP protocol sanity test.

Run from an authorised Mininet host:
    msdac1 python3 /home/rajesh/kavachnet/attacks/test_modbus.py
"""

import socket
import struct

HOST = "10.0.0.1"
PORT = 5020
UNIT_ID = 5
REGISTER = 0x0001


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed during response")
        data.extend(chunk)
    return bytes(data)


def transact(sock, tid, unit_id, pdu):
    mbap = struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit_id)
    sock.sendall(mbap + pdu)

    header = recv_exact(sock, 7)
    r_tid, protocol_id, length, r_unit = struct.unpack(">HHHB", header)

    if protocol_id != 0 or r_tid != tid or r_unit != unit_id:
        raise ValueError("Invalid response MBAP header")

    response_pdu = recv_exact(sock, length - 1)

    if response_pdu[0] & 0x80:
        raise RuntimeError(f"Modbus exception: {response_pdu.hex()}")

    if response_pdu[0] != pdu[0]:
        raise ValueError("Unexpected response function code")

    return response_pdu


def main():
    with socket.create_connection((HOST, PORT), timeout=3) as sock:
        sock.settimeout(3)

        # FC06: Write one holding register.
        write_value = 1
        write_pdu = struct.pack(">BHH", 0x06, REGISTER, write_value)
        write_response = transact(sock, 106, UNIT_ID, write_pdu)

        if write_response != write_pdu:
            raise AssertionError("FC06 response did not echo the request")

        print("[PASS] FC06 write response:", write_response.hex())

        # FC03: Read one holding register.
        read_pdu = struct.pack(">BHH", 0x03, REGISTER, 1)
        read_response = transact(sock, 107, UNIT_ID, read_pdu)

        if len(read_response) != 4 or read_response[1] != 2:
            raise AssertionError(
                f"Unexpected FC03 response: {read_response.hex()}"
            )

        actual_value = struct.unpack(">H", read_response[2:4])[0]

        if actual_value != write_value:
            raise AssertionError(
                f"Expected {write_value}, received {actual_value}"
            )

        print(
            f"[PASS] FC03 read returned register 0x{REGISTER:04x} "
            f"= {actual_value}"
        )

    print("[SUCCESS] Modbus/TCP FC06 write and FC03 read test passed.")


if __name__ == "__main__":
    main()
