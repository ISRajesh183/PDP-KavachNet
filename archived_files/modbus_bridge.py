"""
KavachNet Modbus Bridge
Translates SUMO train position events into Modbus TCP messages
representing MSDAC axle counter reports and OC point machine
commands/confirmations flowing through the station LAN.

Node to Modbus Unit ID mapping (from testbed spec):
  CIU:     Unit ID 1
  OC-1:    Unit ID 2 (points group A - handles junction X)
  OC-2:    Unit ID 3 (points group B)
  OC-3:    Unit ID 4 (signals group)
  MSDAC-1: Unit ID 5 (track_A_X occupancy)
  MSDAC-2: Unit ID 6 (track_X_B and track_X_C occupancy)
"""

import sys
import time
import socket
import struct
import threading
sys.path.append('/usr/share/sumo/tools')
import traci
sys.path.insert(0, '/home/rajesh/kavachnet')
try:
    from alert_writer import increment_forwarded as _inc_fwd
except:
    _inc_fwd = None



# ── Modbus TCP packet builder ──────────────────────────────────────


def build_modbus_packet(transaction_id, unit_id, function_code,
                        register_address, value):
    """
    Build a Modbus/TCP ADU for FC03, FC05 or FC06.

    FC03: value is the requested quantity (1..125).
    FC05: value must be 0x0000 or 0xFF00.
    FC06: value is the 16-bit holding-register value.
    """
    if not 0 <= transaction_id <= 0xFFFF:
        raise ValueError("Transaction ID must be 0..65535")

    if not 0 <= unit_id <= 0xFF:
        raise ValueError("Unit ID must be 0..255")

    if not 0 <= register_address <= 0xFFFF:
        raise ValueError("Register address must be 0..65535")

    if function_code == 0x03:
        if not 1 <= value <= 125:
            raise ValueError("FC03 quantity must be between 1 and 125")
    elif function_code == 0x05:
        if value not in (0x0000, 0xFF00):
            raise ValueError("FC05 coil value must be 0x0000 or 0xFF00")
    elif function_code == 0x06:
        if not 0 <= value <= 0xFFFF:
            raise ValueError("FC06 value must be 0..65535")
    else:
        raise ValueError(f"Unsupported function code: {function_code:#04x}")

    pdu = struct.pack(">BHH", function_code, register_address, value)
    length = 1 + len(pdu)  # Unit ID + PDU
    mbap = struct.pack(">HHHB", transaction_id, 0, length, unit_id)
    return mbap + pdu

# ── Register map (from testbed spec section 5) ─────────────────────

REGISTER_MAP = {
    'track_A_X_occupancy':  {'unit': 5, 'address': 0x0001},
    'track_X_B_occupancy':  {'unit': 6, 'address': 0x0002},
    'track_X_C_occupancy':  {'unit': 6, 'address': 0x0003},
    'junction_X_point_cmd': {'unit': 2, 'address': 0x0010},
    'junction_X_point_cfm': {'unit': 2, 'address': 0x0011},
    'signal_A_aspect':      {'unit': 4, 'address': 0x0020},
    'signal_B_aspect':      {'unit': 4, 'address': 0x0021},
    'signal_C_aspect':      {'unit': 4, 'address': 0x0022},
}

# Function codes
FC_READ_HOLDING  = 0x03
FC_WRITE_COIL    = 0x05
FC_WRITE_HOLDING = 0x06

# Values
CLEAR    = 0x0000
OCCUPIED = 0x0001
NORMAL   = 0x0000
REVERSE  = 0xFF00
RED      = 0x0000
GREEN    = 0xFF00
YELLOW   = 0x0002

# ── Section occupancy state tracker ───────────────────────────────

section_state = {
    'track_A_X': CLEAR,
    'track_X_B': CLEAR,
    'track_X_C': CLEAR,
}

transaction_counter = [1]  # mutable for closure

# ── Modbus sender ─────────────────────────────────────────────────

def send_modbus(host, port, unit_id, function_code,
                register_address, value, description):
    """Send one Modbus/TCP request and read its response."""
    tid = transaction_counter[0]
    transaction_counter[0] = (tid + 1) & 0xFFFF

    pkt = build_modbus_packet(
        tid, unit_id, function_code, register_address, value
    )

    try:
        with socket.create_connection((host, port), timeout=2.0) as sock:
            sock.settimeout(2.0)
            sock.sendall(pkt)

            # Read the fixed 7-byte MBAP header first.
            response_header = b""
            while len(response_header) < 7:
                chunk = sock.recv(7 - len(response_header))
                if not chunk:
                    raise ConnectionError("Connection closed before MBAP header")
                response_header += chunk

            response_tid, protocol_id, length, response_unit = \
                struct.unpack(">HHHB", response_header)

            if protocol_id != 0 or length < 2:
                raise ValueError("Invalid Modbus/TCP response MBAP header")

            remaining = length - 1  # Unit ID is already in the header
            response_pdu = b""
            while len(response_pdu) < remaining:
                chunk = sock.recv(remaining - len(response_pdu))
                if not chunk:
                    raise ConnectionError("Incomplete Modbus response PDU")
                response_pdu += chunk

            if response_tid != tid or response_unit != unit_id:
                raise ValueError("Response transaction ID or Unit ID mismatch")

            if not response_pdu or response_pdu[0] == (function_code | 0x80):
                raise RuntimeError(f"Modbus exception response: {response_pdu.hex()}")

            if response_pdu[0] != function_code:
                raise ValueError("Response function code mismatch")

        print(
            f"[MODBUS OK] {description} | txn={tid} "
            f"unit={unit_id} fc={function_code:#04x} "
            f"address={register_address:#06x}"
        )
        return True

    except Exception as exc:
        print(f"[MODBUS ERROR] {description}: {exc}")
        return False

# ── Event handlers ────────────────────────────────────────────────

def on_section_occupied(section, host='127.0.0.1', port=5020):
    """Called when a train enters a track section."""
    reg = REGISTER_MAP[f'{section}_occupancy']
    send_modbus(host, port, reg['unit'], FC_WRITE_HOLDING,
                reg['address'], OCCUPIED,
                f'MSDAC reports {section} OCCUPIED')

def on_section_clear(section, host='127.0.0.1', port=5020):
    """Called when a train clears a track section."""
    reg = REGISTER_MAP[f'{section}_occupancy']
    send_modbus(host, port, reg['unit'], FC_WRITE_HOLDING,
                reg['address'], CLEAR,
                f'MSDAC reports {section} CLEAR')

def on_junction_point_command(direction, host='127.0.0.1', port=5020):
    """Called when CIU commands junction X point machine."""
    reg = REGISTER_MAP['junction_X_point_cmd']
    value = REVERSE if direction == 'C' else NORMAL
    send_modbus(host, port, reg['unit'], FC_WRITE_COIL,
                reg['address'], value,
                f'CIU commands junction X to '
                f'{"REVERSE (toward C)" if value == REVERSE else "NORMAL (toward B)"}')
    # Simulate OC confirmation after 3 seconds (mechanical movement)
    threading.Timer(3.0, on_junction_point_confirm,
                    args=[direction, host, port]).start()

def on_junction_point_confirm(direction, host='127.0.0.1', port=5020):
    """OC confirms point machine has moved and locked."""
    reg = REGISTER_MAP['junction_X_point_cfm']
    value = REVERSE if direction == 'C' else NORMAL
    send_modbus(host, port, reg['unit'], FC_WRITE_HOLDING,
                reg['address'], value,
                f'OC-1 confirms junction X locked '
                f'{"REVERSE" if value == REVERSE else "NORMAL"}')

def on_signal_change(signal, aspect, host='127.0.0.1', port=5020):
    """Called when CIU changes a signal aspect."""
    reg = REGISTER_MAP[f'signal_{signal}_aspect']
    aspect_map = {'RED': RED, 'GREEN': GREEN, 'YELLOW': YELLOW}
    value = aspect_map.get(aspect, RED)
    send_modbus(host, port, reg['unit'], FC_WRITE_HOLDING,
                reg['address'], value,
                f'CIU sets signal {signal} to {aspect}')

# ── Heartbeat sender ──────────────────────────────────────────────

def send_heartbeats(host='127.0.0.1', port=5020, stop_event=None):
    """
    Send MSDAC heartbeat occupancy reports every 500ms.
    This is the normal periodic reporting that your P4 switch
    monitors for suppression detection.
    """
    while not (stop_event and stop_event.is_set()):
        for section, state in section_state.items():
            reg = REGISTER_MAP[f'{section}_occupancy']
            send_modbus(host, port, reg['unit'], FC_READ_HOLDING,
                       reg['address'], state,
                       f'MSDAC heartbeat {section} '
                       f'{"OCCUPIED" if state == OCCUPIED else "CLEAR"}')
        time.sleep(0.5)  # 500ms heartbeat interval from testbed spec

# ── Main simulation loop ──────────────────────────────────────────

def run_simulation(sumo_port=8813, modbus_host='10.0.0.1',
                   modbus_port=5020):
    print('[KavachNet] Starting Modbus bridge...')
    print(f'[KavachNet] SUMO TraCI port: {sumo_port}')
    print(f'[KavachNet] Modbus target: {modbus_host}:{modbus_port}')

    # Start heartbeat thread
    stop_event = threading.Event()
    hb_thread = threading.Thread(
        target=send_heartbeats,
        args=(modbus_host, modbus_port, stop_event),
        daemon=True
    )
    hb_thread.start()
    print('[KavachNet] Heartbeat thread started (500ms interval)')

    # Connect to SUMO
    traci.init(sumo_port)
    print('[KavachNet] Connected to SUMO')

    prev_edges = {}      # track last known edge per vehicle
    junction_directed = {}  # track if junction command was sent

    step = 0
    while step < 2000:
        traci.simulationStep()
        time.sleep(0.05)  # 50ms delay so GUI is visible
        vehicles = traci.vehicle.getIDList()

        for v in vehicles:
            edge = traci.vehicle.getRoadID(v)
            prev_edge = prev_edges.get(v, None)

            # Detect edge transitions
            if edge != prev_edge:

                # Train entering track_A_X
                if edge == 'track_A_X' and prev_edge is None:
                    section_state['track_A_X'] = OCCUPIED
                    on_section_occupied('track_A_X',
                                       modbus_host, modbus_port)

                # Train leaving track_A_X entering junction
                elif (prev_edge == 'track_A_X' and
                      edge.startswith(':junctionX')):
                    section_state['track_A_X'] = CLEAR
                    on_section_clear('track_A_X',
                                    modbus_host, modbus_port)
                    # Determine junction direction from route
                    route = traci.vehicle.getRouteID(v)
                    direction = 'C' if 'to_C' in route else 'B'
                    if v not in junction_directed:
                        junction_directed[v] = True
                        on_junction_point_command(direction,
                                                 modbus_host,
                                                 modbus_port)
                        on_signal_change('A', 'RED',
                                        modbus_host, modbus_port)

                # Train entering track_X_B
                elif edge == 'track_X_B':
                    section_state['track_X_B'] = OCCUPIED
                    on_section_occupied('track_X_B',
                                       modbus_host, modbus_port)
                    on_signal_change('B', 'RED',
                                    modbus_host, modbus_port)

                # Train entering track_X_C
                elif edge == 'track_X_C':
                    section_state['track_X_C'] = OCCUPIED
                    on_section_occupied('track_X_C',
                                       modbus_host, modbus_port)
                    on_signal_change('C', 'RED',
                                    modbus_host, modbus_port)

                # Train leaving track_X_B (arrived at Station B)
                elif (prev_edge == 'track_X_B' and
                      not edge.startswith('track')):
                    section_state['track_X_B'] = CLEAR
                    on_section_clear('track_X_B',
                                    modbus_host, modbus_port)
                    on_signal_change('B', 'GREEN',
                                    modbus_host, modbus_port)

                # Train leaving track_X_C (arrived at Station C)
                elif (prev_edge == 'track_X_C' and
                      not edge.startswith('track')):
                    section_state['track_X_C'] = CLEAR
                    on_section_clear('track_X_C',
                                    modbus_host, modbus_port)
                    on_signal_change('C', 'GREEN',
                                    modbus_host, modbus_port)

            prev_edges[v] = edge
        step += 1

    traci.close()
    stop_event.set()
    print('[KavachNet] Simulation complete')

if __name__ == '__main__':
    run_simulation()
