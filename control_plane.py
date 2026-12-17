"""
KavachNet Control Plane — Alert Receiver and Reasoning Module
Listens for digest alerts from BMv2 P4 switch via Thrift
Generates structured human-readable alert explanations
"""

import sys
import time
import struct
import logging
import threading
from datetime import datetime

# BMv2 runtime API
sys.path.append('/home/rajesh/behavioral-model/tools')
sys.path.append('/home/rajesh/behavioral-model/targets/simple_switch')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
log = logging.getLogger('KavachNet-ControlPlane')

# Alert type names
ALERT_NAMES = {
    0x01: 'FORGED_SOURCE',
    0x02: 'REPLAY',
    0x03: 'SUPPRESSION',
    0x04: 'IMPLAUSIBLE_VALUE',
}

# Unit ID to device name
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

# Register address to meaning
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

# Function code names
FC_NAMES = {
    0x03: 'READ_HOLDING_REGISTERS',
    0x05: 'WRITE_SINGLE_COIL',
}

# Known legitimate MACs
KNOWN_MACS = {
    '00:00:00:00:00:01': 'CIU',
    '00:00:00:00:00:02': 'OC-1',
    '00:00:00:00:00:03': 'OC-2',
    '00:00:00:00:00:04': 'OC-3',
    '00:00:00:00:00:05': 'MSDAC-1',
    '00:00:00:00:00:06': 'MSDAC-2',
    '00:00:00:00:00:07': 'VDU',
    '00:00:00:00:00:08': 'Attacker',
}

def mac_to_str(mac_int):
    """Convert 48-bit integer to MAC string."""
    mac_bytes = mac_int.to_bytes(6, 'big')
    return ':'.join(f'{b:02x}' for b in mac_bytes)

def ip_to_str(ip_int):
    """Convert 32-bit integer to IP string."""
    return '.'.join(str((ip_int >> (8*i)) & 0xFF)
                    for i in [3, 2, 1, 0])

def generate_alert_explanation(alert):
    """
    Generate structured human-readable alert explanation.
    This is the 'reasoning for detections' feature.
    """
    alert_type   = alert['alert_type']
    src_mac      = mac_to_str(alert['src_mac'])
    src_ip       = ip_to_str(alert['src_ip'])
    unit_id      = alert['modbus_unit_id']
    fc           = alert['modbus_fc']
    reg          = alert['modbus_register']
    val          = alert['modbus_value']
    txn_id       = alert['transaction_id']

    device_name  = UNIT_NAMES.get(unit_id, f'Unknown(unit={unit_id})')
    reg_name     = REGISTER_NAMES.get(reg, f'register={reg:#06x}')
    fc_name      = FC_NAMES.get(fc, f'fc={fc:#04x}')
    mac_owner    = KNOWN_MACS.get(src_mac, 'UNKNOWN DEVICE')
    alert_name   = ALERT_NAMES.get(alert_type, f'UNKNOWN({alert_type})')

    explanation = {
        'timestamp':   datetime.now().isoformat(),
        'alert_type':  alert_name,
        'severity':    'HIGH' if alert_type == 0x01 else 'MEDIUM',
        'summary':     '',
        'detail':      '',
        'action':      '',
        'raw': {
            'src_mac':    src_mac,
            'src_ip':     src_ip,
            'unit_id':    unit_id,
            'fc':         f'{fc:#04x}',
            'register':   f'{reg:#06x}',
            'value':      f'{val:#06x}',
            'txn_id':     txn_id,
        }
    }

    if alert_type == 0x01:  # FORGED SOURCE
        explanation['summary'] = (
            f'Forged source detected on Modbus message '
            f'claiming to be from {device_name}'
        )
        explanation['detail'] = (
            f'A Modbus {fc_name} packet targeting {reg_name} '
            f'(Unit ID {unit_id} = {device_name}) arrived from '
            f'source MAC {src_mac} ({mac_owner}) / IP {src_ip}. '
            f'This source is not the registered legitimate sender '
            f'for Unit ID {unit_id}. Transaction ID: {txn_id}. '
            f'Value attempted: {val:#06x}.'
        )
        explanation['action'] = (
            'Packet DROPPED. Verify physical access to station LAN. '
            'Check for unauthorized devices connected to OFC ring.'
        )

    elif alert_type == 0x02:  # REPLAY
        explanation['summary'] = (
            f'Replay attack detected on {device_name} message'
        )
        explanation['detail'] = (
            f'A Modbus message from {device_name} (Unit ID {unit_id}) '
            f'has a repeated or stale Transaction ID {txn_id}. '
            f'This matches a previously seen message, indicating '
            f'capture-and-replay of an old legitimate frame.'
        )
        explanation['action'] = (
            'Packet DROPPED. Monitor for further replay attempts.'
        )

    elif alert_type == 0x03:  # SUPPRESSION
        explanation['summary'] = (
            f'Heartbeat suppression detected from {device_name}'
        )
        explanation['detail'] = (
            f'Device {device_name} (Unit ID {unit_id}) has not sent '
            f'its expected heartbeat message within the 1500ms threshold. '
            f'This may indicate a suppression attack or device failure.'
        )
        explanation['action'] = (
            'ALERT ONLY — verify device connectivity and physical status.'
        )

    elif alert_type == 0x04:  # IMPLAUSIBLE VALUE
        explanation['summary'] = (
            f'Implausible register value detected from {device_name}'
        )
        explanation['detail'] = (
            f'A Modbus {fc_name} packet from {device_name} '
            f'(Unit ID {unit_id}) reports {reg_name} = {val:#06x}, '
            f'which is outside the valid range for this register. '
            f'This may indicate false data injection.'
        )
        explanation['action'] = (
            'Packet DROPPED. Verify physical sensor readings.'
        )

    return explanation

def print_alert(explanation):
    """Print formatted alert to terminal."""
    sep = '=' * 70
    log.warning(sep)
    log.warning(f"🚨 KAVACHNET ALERT: {explanation['alert_type']}")
    log.warning(f"   Severity : {explanation['severity']}")
    log.warning(f"   Time     : {explanation['timestamp']}")
    log.warning(f"   Summary  : {explanation['summary']}")
    log.warning(f"   Detail   : {explanation['detail']}")
    log.warning(f"   Action   : {explanation['action']}")
    log.warning(f"   Raw data : {explanation['raw']}")
    log.warning(sep)

class DigestReceiver:
    """
    Receives digest alerts from BMv2 via Thrift.
    BMv2 sends digests when P4 data plane flags a packet.
    """
    def __init__(self, thrift_port=9090):
        self.thrift_port = thrift_port
        self.running     = False

    def parse_digest(self, digest_data):
        """
        Parse raw digest bytes from BMv2.
        Format matches alert_digest_t struct in P4:
        alert_type(1) + src_mac(6) + src_ip(4) +
        unit_id(1) + fc(1) + register(2) + value(2) + txn_id(2)
        Total: 19 bytes
        """
        if len(digest_data) < 19:
            log.error(f'Digest too short: {len(digest_data)} bytes')
            return None
        try:
            alert_type  = digest_data[0]
            src_mac     = int.from_bytes(digest_data[1:7], 'big')
            src_ip      = int.from_bytes(digest_data[7:11], 'big')
            unit_id     = digest_data[11]
            fc          = digest_data[12]
            register    = int.from_bytes(digest_data[13:15], 'big')
            value       = int.from_bytes(digest_data[15:17], 'big')
            txn_id      = int.from_bytes(digest_data[17:19], 'big')
            return {
                'alert_type':       alert_type,
                'src_mac':          src_mac,
                'src_ip':           src_ip,
                'modbus_unit_id':   unit_id,
                'modbus_fc':        fc,
                'modbus_register':  register,
                'modbus_value':     value,
                'transaction_id':   txn_id,
            }
        except Exception as e:
            log.error(f'Digest parse error: {e}')
            return None

    def connect_thrift(self):
        """Connect to BMv2 Thrift server."""
        try:
            sys.path.insert(0, '/home/rajesh/behavioral-model/tools')
            from runtime_CLI import RuntimeAPI, PreType
            from thrift.transport import TSocket, TTransport
            from thrift.protocol import TBinaryProtocol
            import nnpy

            # Use nanomsg to receive digests
            self.socket = nnpy.Socket(nnpy.AF_SP, nnpy.SUB)
            self.socket.setsockopt(
                nnpy.SUB, nnpy.SUB_SUBSCRIBE, '')
            self.socket.connect(
                'ipc:///tmp/bm-0-log.ipc')
            log.info('Connected to BMv2 nanomsg digest channel')
            return True
        except Exception as e:
            log.warning(f'Nanomsg connection failed: {e}')
            log.info('Running in simulation mode')
            return False

    def run_simulation_mode(self):
        """
        Simulation mode — manually trigger alerts for testing
        without nanomsg. Useful for testing the reasoning module
        before full BMv2 digest integration.
        """
        log.info('Control plane running in simulation mode')
        log.info('Send test alerts via: python3 test_alert.py')

        # Keep running and wait for manual triggers
        while self.running:
            time.sleep(1)

    def start(self):
        self.running = True
        log.info('KavachNet Control Plane starting...')
        log.info(f'Connecting to BMv2 on Thrift port {self.thrift_port}')

        connected = self.connect_thrift()
        if not connected:
            self.run_simulation_mode()
            return

        log.info('Listening for P4 digest alerts...')
        while self.running:
            try:
                msg = self.socket.recv()
                alert = self.parse_digest(msg)
                if alert:
                    explanation = generate_alert_explanation(alert)
                    print_alert(explanation)
            except Exception as e:
                log.error(f'Digest receive error: {e}')
                time.sleep(0.1)

    def stop(self):
        self.running = False

if __name__ == '__main__':
    receiver = DigestReceiver(thrift_port=9090)
    try:
        receiver.start()
    except KeyboardInterrupt:
        receiver.stop()
        log.info('Control plane stopped')
