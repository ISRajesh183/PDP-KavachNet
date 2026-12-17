"""
KavachNet Modbus Server — persistent connection support
Handles multiple packets per TCP connection.
"""
import logging
import struct
import socketserver
import threading
import time

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
log = logging.getLogger('KavachNet-CIU')

UNIT_NAMES = {
    1: 'CIU',
    2: 'OC-1 (Points Group A)',
    3: 'OC-2 (Points Group B)',
    4: 'OC-3 (Signals Group)',
    5: 'MSDAC-1 (track_A_X)',
    6: 'MSDAC-2 (track_X_B/C)',
    7: 'VDU',
    8: 'HMI/SCADA',
}

REGISTER_NAMES = {
    0x0001: 'track_A_X occupancy',
    0x0002: 'track_X_B occupancy',
    0x0003: 'track_X_C occupancy',
    0x0010: 'junction_X point command',
    0x0011: 'junction_X point confirmation',
    0x0020: 'signal_A aspect',
    0x0021: 'signal_B aspect',
    0x0022: 'signal_C aspect',
}

def decode_value(register, value):
    occupancy = [0x0001, 0x0002, 0x0003]
    point     = [0x0010, 0x0011]
    signal    = [0x0020, 0x0021, 0x0022]
    if register in occupancy:
        return 'OCCUPIED' if value else 'CLEAR'
    elif register in point:
        return 'REVERSE' if value == 0xFF00 else 'NORMAL'
    elif register in signal:
        if value == 0x0000: return 'RED'
        if value == 0xFF00: return 'GREEN'
        if value == 0x0002: return 'YELLOW'
    return f'0x{value:04x}'

class ModbusHandler(socketserver.BaseRequestHandler):
    def handle(self):
        """Handle persistent connection — read multiple packets."""
        while True:
            try:
                # Read MBAP header (7 bytes)
                header = b''
                while len(header) < 7:
                    chunk = self.request.recv(7 - len(header))
                    if not chunk:
                        return  # connection closed
                    header += chunk

                if len(header) < 7:
                    return

                transaction_id = struct.unpack('>H', header[0:2])[0]
                length         = struct.unpack('>H', header[4:6])[0]
                unit_id        = header[6]

                # Read PDU (length - 1 for unit_id already read)
                pdu_len = length - 1
                pdu = b''
                while len(pdu) < pdu_len:
                    chunk = self.request.recv(pdu_len - len(pdu))
                    if not chunk:
                        return
                    pdu += chunk

                if len(pdu) < 1:
                    continue

                function_code = pdu[0]

                if function_code in [0x03, 0x05] and len(pdu) >= 5:
                    register_address = struct.unpack('>H', pdu[1:3])[0]
                    value            = struct.unpack('>H', pdu[3:5])[0]

                    device   = UNIT_NAMES.get(unit_id,
                               f'Unknown(unit={unit_id})')
                    reg_name = REGISTER_NAMES.get(register_address,
                               f'reg={register_address:#06x}')
                    val_str  = decode_value(register_address, value)
                    fc_name  = 'READ' if function_code == 0x03 \
                               else 'WRITE'

                    log.info(
                        f'[{fc_name}] txn={transaction_id:5d} | '
                        f'{device:30s} | {reg_name:35s} | {val_str}'
                    )

                    # Send minimal response
                    response = (header[:6] +
                                bytes([unit_id, function_code,
                                       0x02, pdu[3], pdu[4]]))
                    self.request.send(response)

            except Exception:
                return

class ThreadedModbusServer(socketserver.ThreadingMixIn,
                           socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads      = True

def run_server(host='0.0.0.0', port=5020):
    log.info(f'KavachNet CIU Modbus server starting on {host}:{port}')
    log.info('Persistent connection mode — handles multiple packets')
    log.info('-' * 70)
    with ThreadedModbusServer((host, port), ModbusHandler) as server:
        server.serve_forever()

if __name__ == '__main__':
    run_server()
