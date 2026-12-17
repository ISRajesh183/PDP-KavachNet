"""
KavachNet Modbus Server — persistent connection support
Handles multiple packets per TCP connection.

Supported function codes:
    0x03 - Read Holding Registers
    0x05 - Write Single Coil
    0x06 - Write Single Register
"""

import logging
import socketserver
import struct
import threading

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger("KavachNet-CIU")

UNIT_NAMES = {
    1: "CIU",
    2: "OC-1 (Points Group A)",
    3: "OC-2 (Points Group B)",
    4: "OC-3 (Signals Group)",
    5: "MSDAC-1 (track_A_X)",
    6: "MSDAC-2 (track_X_B/C)",
    7: "VDU",
    8: "HMI/SCADA",
}

REGISTER_NAMES = {
    0x0001: "track_A_X occupancy",
    0x0002: "track_X_B occupancy",
    0x0003: "track_X_C occupancy",
    0x0010: "junction_X point command",
    0x0011: "junction_X point confirmation",
    0x0020: "signal_A aspect",
    0x0021: "signal_B aspect",
    0x0022: "signal_C aspect",
}

# Shared simulated holding-register and coil state.
holding_registers = {
    0x0001: 0,
    0x0002: 0,
    0x0003: 0,
    0x0010: 0,
    0x0011: 0,
    0x0020: 0,
    0x0021: 0,
    0x0022: 0,
}

coils = {}
state_lock = threading.Lock()


def recv_exact(sock, size):
    """Read exactly size bytes or return None on a closed connection."""
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def exception_response(function_code, exception_code):
    return bytes([function_code | 0x80, exception_code])


def process_pdu(unit_id, pdu):
    """Process one Modbus PDU and return its response PDU."""
    if not pdu:
        return None

    function_code = pdu[0]
    device = UNIT_NAMES.get(unit_id, f"Unknown Unit {unit_id}")

    # FC03: Read Holding Registers
    if function_code == 0x03:
        if len(pdu) != 5:
            return exception_response(function_code, 0x03)

        address, quantity = struct.unpack(">HH", pdu[1:5])

        if quantity < 1 or quantity > 125:
            return exception_response(function_code, 0x03)

        if address + quantity > 0x10000:
            return exception_response(function_code, 0x02)

        with state_lock:
            values = [
                holding_registers.get(address + offset, 0)
                for offset in range(quantity)
            ]

        payload = b"".join(struct.pack(">H", value) for value in values)
        response = bytes([function_code, len(payload)]) + payload

        log.info(
            "[READ] %s unit=%d address=0x%04x quantity=%d values=%s",
            device, unit_id, address, quantity,
            [f"0x{x:04x}" for x in values]
        )
        return response

    # FC05: Write Single Coil
    if function_code == 0x05:
        if len(pdu) != 5:
            return exception_response(function_code, 0x03)

        address, value = struct.unpack(">HH", pdu[1:5])

        if value not in (0x0000, 0xFF00):
            return exception_response(function_code, 0x03)

        with state_lock:
            coils[address] = 1 if value == 0xFF00 else 0

        log.info(
            "[WRITE COIL] %s unit=%d address=0x%04x value=%s",
            device, unit_id, address,
            "ON" if value == 0xFF00 else "OFF"
        )
        return pdu  # FC05 response echoes the request.

    # FC06: Write Single Holding Register
    if function_code == 0x06:
        if len(pdu) != 5:
            return exception_response(function_code, 0x03)

        address, value = struct.unpack(">HH", pdu[1:5])

        with state_lock:
            holding_registers[address] = value

        register_name = REGISTER_NAMES.get(
            address, f"register 0x{address:04x}"
        )

        log.info(
            "[WRITE REGISTER] %s unit=%d %s value=0x%04x",
            device, unit_id, register_name, value
        )
        return pdu  # FC06 response echoes the request.

    # Illegal function
    return exception_response(function_code, 0x01)


class ModbusHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            # MBAP: transaction(2), protocol(2), length(2), unit(1)
            header = recv_exact(self.request, 7)
            if header is None:
                return

            transaction_id, protocol_id, length, unit_id = \
                struct.unpack(">HHHB", header)

            # Length counts Unit ID plus PDU.
            if protocol_id != 0 or length < 2 or length > 254:
                log.warning(
                    "Invalid MBAP header from %s: protocol=%d length=%d",
                    self.client_address, protocol_id, length
                )
                return

            pdu = recv_exact(self.request, length - 1)
            if pdu is None:
                return

            response_pdu = process_pdu(unit_id, pdu)
            if response_pdu is None:
                return

            response_length = 1 + len(response_pdu)
            response_header = struct.pack(
                ">HHHB",
                transaction_id,
                0,
                response_length,
                unit_id
            )

            try:
                self.request.sendall(response_header + response_pdu)
            except OSError:
                return


class ThreadedModbusServer(
    socketserver.ThreadingMixIn,
    socketserver.TCPServer
):
    allow_reuse_address = True
    daemon_threads = True


def run_server(host="0.0.0.0", port=5020):
    log.info("KavachNet Modbus/TCP CIU server listening on %s:%d", host, port)
    log.info("Supported function codes: FC03, FC05, FC06")

    with ThreadedModbusServer((host, port), ModbusHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    run_server()
