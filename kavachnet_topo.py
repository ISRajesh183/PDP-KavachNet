import os
import sys
import subprocess
import threading
import time

sys.path.insert(0, '/home/rajesh/kavachnet')

from mininet.net import Mininet
from mininet.topo import Topo
from mininet.log import setLogLevel, info
from mininet.cli import CLI
from p4_mininet import P4Switch, P4Host

P4_JSON     = '/home/rajesh/kavachnet/p4/build/kavachnet_v6.json'
BMV2_PATH   = 'simple_switch'
THRIFT_PORT = 9090

def load_rules():
    time.sleep(3)
    info('\n*** Loading forwarding rules into BMv2...\n')
    rules = """
mc_mgrp_create 1
mc_node_create 1 1 2 3 4 5 6 7 8
mc_node_associate 1 0
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:01 => 1
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:02 => 2
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:03 => 3
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:04 => 4
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:05 => 5
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:06 => 6
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:07 => 7
table_add KavachNetIngress.mac_forward forward 00:00:00:00:00:08 => 8
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.1 00:00:00:00:00:01 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.2 00:00:00:00:00:02 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.3 00:00:00:00:00:03 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.4 00:00:00:00:00:04 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.5 00:00:00:00:00:05 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.6 00:00:00:00:00:06 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.7 00:00:00:00:00:07 =>
table_add KavachNetIngress.modbus_source_whitelist NoAction 10.0.0.100 00:15:5d:e4:12:ae =>
table_add KavachNetIngress.valid_value_range check_range 0x0001 => 0 1
table_add KavachNetIngress.valid_value_range check_range 0x0002 => 0 1
table_add KavachNetIngress.valid_value_range check_range 0x0003 => 0 1
table_add KavachNetIngress.valid_value_range check_binary 0x0010 =>
table_add KavachNetIngress.valid_value_range check_binary 0x0011 =>
table_add KavachNetIngress.valid_value_range check_range 0x0020 => 0 2
table_add KavachNetIngress.valid_value_range check_range 0x0021 => 0 2
table_add KavachNetIngress.valid_value_range check_range 0x0022 => 0 2
"""
    proc = subprocess.Popen(
        ['simple_switch_CLI', '--thrift-port', str(THRIFT_PORT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    stdout, stderr = proc.communicate(input=rules.encode())
    info(f'*** Rules loaded:\n{stdout.decode()}\n')

class KavachNetTopo(Topo):
    def build(self):
        switch = self.addSwitch(
            's1',
            cls=P4Switch,
            sw_path=BMV2_PATH,
            json_path=P4_JSON,
            thrift_port=THRIFT_PORT,
            log_console=False,
            log_file='/tmp/kavachnet_bmv2.log'
        )

        ciu      = self.addHost('ciu',
                                cls=P4Host,
                                ip='10.0.0.1/24',
                                mac='00:00:00:00:00:01')
        oc1      = self.addHost('oc1',
                                cls=P4Host,
                                ip='10.0.0.2/24',
                                mac='00:00:00:00:00:02')
        oc2      = self.addHost('oc2',
                                cls=P4Host,
                                ip='10.0.0.3/24',
                                mac='00:00:00:00:00:03')
        oc3      = self.addHost('oc3',
                                cls=P4Host,
                                ip='10.0.0.4/24',
                                mac='00:00:00:00:00:04')
        msdac1   = self.addHost('msdac1',
                                cls=P4Host,
                                ip='10.0.0.5/24',
                                mac='00:00:00:00:00:05')
        msdac2   = self.addHost('msdac2',
                                cls=P4Host,
                                ip='10.0.0.6/24',
                                mac='00:00:00:00:00:06')
        vdu      = self.addHost('vdu',
                                cls=P4Host,
                                ip='10.0.0.7/24',
                                mac='00:00:00:00:00:07')
        attacker = self.addHost('attacker',
                                cls=P4Host,
                                ip='10.0.0.8/24',
                                mac='00:00:00:00:00:08')

        self.addLink(ciu,      switch)
        self.addLink(oc1,      switch)
        self.addLink(oc2,      switch)
        self.addLink(oc3,      switch)
        self.addLink(msdac1,   switch)
        self.addLink(msdac2,   switch)
        self.addLink(vdu,      switch)
        self.addLink(attacker, switch)

def run():
    setLogLevel('info')
    topo = KavachNetTopo()
    net  = Mininet(
        topo=topo,
        host=P4Host,
        switch=P4Switch,
        controller=None,
        autoSetMacs=False
    )
    net.start()

    # Disable checksum offloading on all hosts
    for host in net.hosts:
        host.cmd("ethtool -K eth0 rx off tx off sg off tso off gso off gro off lro off 2>/dev/null")

    # Disable TCP timestamps so P4 can parse Modbus (dataOffset stays 5)
    for host in net.hosts:
        host.cmd("sysctl -w net.ipv4.tcp_timestamps=0")
    os.system("sysctl -w net.ipv4.tcp_timestamps=0")

    # Load rules after switch starts
    t = threading.Thread(target=load_rules, daemon=True)
    t.start()
    time.sleep(5)

    info('\n*** KavachNet Station LAN with BMv2 P4 Switch\n')
    info('    CIU      (Unit 1): 10.0.0.1\n')
    info('    OC-1     (Unit 2): 10.0.0.2\n')
    info('    OC-2     (Unit 3): 10.0.0.3\n')
    info('    OC-3     (Unit 4): 10.0.0.4\n')
    info('    MSDAC-1  (Unit 5): 10.0.0.5\n')
    info('    MSDAC-2  (Unit 6): 10.0.0.6\n')
    info('    VDU      (Unit 7): 10.0.0.7\n')
    info('    Attacker (Unit 8): 10.0.0.8\n')

    info('\n*** Testing connectivity through P4 switch...\n')
    net.pingAll()

    info('\n*** Starting CLI\n')
    os.system('ip addr add 10.0.0.100/24 dev s1-eth1 2>/dev/null')
    os.system('ip link set s1-eth1 up 2>/dev/null')
    info('\n*** Host IP 10.0.0.100 added on s1-eth1\n')
    CLI(net)
    net.stop()

if __name__ == '__main__':
    run()
