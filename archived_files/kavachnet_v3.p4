#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_IPV4   = 0x0800;
const bit<16> TYPE_ARP    = 0x0806;
const bit<8>  PROTO_TCP   = 6;
const bit<16> MODBUS_PORT = 5020;

const bit<8> ALERT_FORGED_SOURCE  = 0x01;
const bit<8> ALERT_REPLAY         = 0x02;
const bit<8> ALERT_SUPPRESSION    = 0x03;
const bit<8> ALERT_IMPLAUSIBLE    = 0x04;

typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header arp_t {
    bit<16>   hwType;
    bit<16>   protoType;
    bit<8>    hwAddrLen;
    bit<8>    protoAddrLen;
    bit<16>   opcode;
    macAddr_t srcHwAddr;
    ip4Addr_t srcProtoAddr;
    macAddr_t dstHwAddr;
    ip4Addr_t dstProtoAddr;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<9>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

struct alert_digest_t {
    bit<8>    alert_type;
    bit<48>   src_mac;
    bit<32>   src_ip;
    bit<16>   dst_port;
}

struct metadata_t {
    bit<1>  is_modbus_tcp;
    bit<1>  alert_triggered;
    bit<8>  alert_type;
}

struct headers_t {
    ethernet_t ethernet;
    arp_t      arp;
    ipv4_t     ipv4;
    tcp_t      tcp;
}

/*========================================================
 * PARSER — simplified, no Modbus parsing
 * Detection based on IP/MAC/port, not payload content
 *========================================================*/
parser KavachNetParser(
    packet_in packet,
    out headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    state start {
        transition parse_ethernet;
    }
    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            TYPE_ARP:  parse_arp;
            default:   accept;
        }
    }
    state parse_arp {
        packet.extract(hdr.arp);
        transition accept;
    }
    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            PROTO_TCP: parse_tcp;
            default:   accept;
        }
    }
    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }
}

control KavachNetVerifyChecksum(
    inout headers_t hdr,
    inout metadata_t meta)
{ apply { } }

/*========================================================
 * INGRESS — Forged source detection at IP/MAC/port level
 *========================================================*/
control KavachNetIngress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    action drop() {
        mark_to_drop(standard_metadata);
    }

    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action mark_forged_source() {
        meta.alert_triggered = 1;
        meta.alert_type      = ALERT_FORGED_SOURCE;
    }

    action send_alert_and_drop() {
        digest<alert_digest_t>(1, {
            meta.alert_type,
            hdr.ethernet.srcAddr,
            hdr.ipv4.srcAddr,
            hdr.tcp.dstPort
        });
        mark_to_drop(standard_metadata);
    }

    /* L2 MAC forwarding */
    table mac_forward {
        key = {
            hdr.ethernet.dstAddr: exact;
        }
        actions = { forward; drop; }
        default_action = drop();
        size = 16;
    }

    /*
     * Forged source detection:
     * Maps legitimate source IP → allowed to send to Modbus port
     * Any IP not in this table sending to port 5020 is flagged
     * This works regardless of TCP options or payload parsing
     */
    table modbus_source_whitelist {
        key = {
            hdr.ipv4.srcAddr:    exact;
            hdr.ethernet.srcAddr: exact;
        }
        actions = {
            NoAction;           // legitimate source
            mark_forged_source; // unlisted source
        }
        default_action = mark_forged_source();
        size = 32;
    }

    apply {
        meta.is_modbus_tcp   = 0;
        meta.alert_triggered = 0;
        meta.alert_type      = 0;

        if (hdr.tcp.isValid()) {
            /*
             * Check forged source on any TCP packet
             * targeting Modbus port 5020
             */
            if (hdr.tcp.dstPort == MODBUS_PORT) {
                meta.is_modbus_tcp = 1;
                modbus_source_whitelist.apply();
            }
        }

        /* Route based on detection result */
        if (meta.alert_triggered == 1) {
            send_alert_and_drop();
        } else if (hdr.arp.isValid() &&
                   hdr.ethernet.dstAddr == 0xFFFFFFFFFFFF) {
            standard_metadata.mcast_grp = 1;
        } else {
            mac_forward.apply();
        }
    }
}

control KavachNetEgress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{ apply { } }

control KavachNetComputeChecksum(
    inout headers_t hdr,
    inout metadata_t meta)
{
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version, hdr.ipv4.ihl,
              hdr.ipv4.diffserv, hdr.ipv4.totalLen,
              hdr.ipv4.identification, hdr.ipv4.flags,
              hdr.ipv4.fragOffset, hdr.ipv4.ttl,
              hdr.ipv4.protocol, hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

control KavachNetDeparser(
    packet_out packet,
    in headers_t hdr)
{
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.arp);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
    }
}

V1Switch(
    KavachNetParser(),
    KavachNetVerifyChecksum(),
    KavachNetIngress(),
    KavachNetEgress(),
    KavachNetComputeChecksum(),
    KavachNetDeparser()
) main;
