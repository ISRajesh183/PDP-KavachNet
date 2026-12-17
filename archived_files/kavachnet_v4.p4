/* KavachNet P4 Program - Version 4
 * Adds replay detection via stateful register tracking
 * Built on top of v3 forged source detection
 * Target: BMv2 simple_switch
 */

#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_IPV4   = 0x0800;
const bit<16> TYPE_ARP    = 0x0806;
const bit<8>  PROTO_TCP   = 6;
const bit<16> MODBUS_PORT = 5020;

const bit<8> ALERT_FORGED_SOURCE = 0x01;
const bit<8> ALERT_REPLAY        = 0x02;
const bit<8> ALERT_SUPPRESSION   = 0x03;
const bit<8> ALERT_IMPLAUSIBLE   = 0x04;

typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

/*========================================================
 * HEADERS
 *========================================================*/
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

header modbus_t {
    bit<16> transaction_id;
    bit<16> protocol_id;
    bit<16> length;
    bit<8>  unit_id;
    bit<8>  function_code;
}

header modbus_pdu_t {
    bit<16> register_address;
    bit<16> value;
}

struct alert_digest_t {
    bit<8>    alert_type;
    bit<48>   src_mac;
    bit<32>   src_ip;
    bit<16>   dst_port;
    bit<16>   transaction_id;
    bit<8>    unit_id;
}

struct metadata_t {
    bit<1>  is_modbus_tcp;
    bit<1>  alert_triggered;
    bit<8>  alert_type;
    bit<16> modbus_transaction_id;
    bit<8>  modbus_unit_id;
    bit<32> register_index;
}

struct headers_t {
    ethernet_t   ethernet;
    arp_t        arp;
    ipv4_t       ipv4;
    tcp_t        tcp;
    modbus_t     modbus;
    modbus_pdu_t modbus_pdu;
}

/*========================================================
 * PARSER
 * Parses Modbus when dataOffset == 5 (no TCP options)
 * This is true for established connections sending data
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
        transition select(
            hdr.tcp.dstPort,
            hdr.tcp.srcPort,
            hdr.tcp.dataOffset)
        {
            (MODBUS_PORT, _, 5): parse_modbus;
            (_, MODBUS_PORT, 5): parse_modbus;
            default:             accept;
        }
    }
    state parse_modbus {
        packet.extract(hdr.modbus);
        transition select(hdr.modbus.function_code) {
            0x03: parse_modbus_pdu;
            0x05: parse_modbus_pdu;
            default: accept;
        }
    }
    state parse_modbus_pdu {
        packet.extract(hdr.modbus_pdu);
        transition accept;
    }
}

control KavachNetVerifyChecksum(
    inout headers_t hdr,
    inout metadata_t meta)
{ apply { } }

/*========================================================
 * INGRESS — Forged source + Replay detection
 *========================================================*/
control KavachNetIngress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    /*
     * REPLAY DETECTION REGISTER
     * Stores last seen transaction_id per source IP
     * Index = lower 8 bits of source IP (sufficient for
     * our 8-node testbed where IPs are 10.0.0.1 to 10.0.0.8)
     * Size 256 covers all possible last-octet values
     * Value: last seen Modbus transaction_id from that IP
     */
    register<bit<16>>(256) last_transaction_id;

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

    action mark_replay() {
        meta.alert_triggered = 1;
        meta.alert_type      = ALERT_REPLAY;
    }

    action send_alert_and_drop() {
        digest<alert_digest_t>(1, {
            meta.alert_type,
            hdr.ethernet.srcAddr,
            hdr.ipv4.srcAddr,
            hdr.tcp.dstPort,
            meta.modbus_transaction_id,
            meta.modbus_unit_id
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

    /* Forged source whitelist — same as v3 */
    table modbus_source_whitelist {
        key = {
            hdr.ipv4.srcAddr:     exact;
            hdr.ethernet.srcAddr: exact;
        }
        actions = {
            NoAction;
            mark_forged_source;
        }
        default_action = mark_forged_source();
        size = 32;
    }

    apply {
        meta.is_modbus_tcp        = 0;
        meta.alert_triggered      = 0;
        meta.alert_type           = 0;
        meta.modbus_transaction_id = 0;
        meta.modbus_unit_id        = 0;

        if (hdr.tcp.isValid()) {
            if (hdr.tcp.dstPort == MODBUS_PORT) {
                meta.is_modbus_tcp = 1;

                /* DETECTION RULE 1: Forged Source */
                modbus_source_whitelist.apply();

                /* DETECTION RULE 2: Replay
                 * Only check replay on Modbus data packets
                 * (where Modbus header was parsed successfully)
                 * Uses last 8 bits of source IP as register index
                 */
                if (meta.alert_triggered == 0 &&
                    hdr.modbus.isValid()) {

                    meta.modbus_transaction_id =
                        hdr.modbus.transaction_id;
                    meta.modbus_unit_id =
                        hdr.modbus.unit_id;

                    /* Compute register index from source IP
                     * last octet: 10.0.0.X → index X */
                    bit<32> reg_idx =
                        (bit<32>)(hdr.ipv4.srcAddr & 0xFF);

                    /* Read last seen transaction ID */
                    bit<16> last_txn;
                    last_transaction_id.read(last_txn, reg_idx);

                    /* Check for replay:
                     * If current transaction_id <= last seen
                     * AND last_txn != 0 (0 means first packet)
                     * then this is a replay or out-of-order
                     *
                     * Note: legitimate Modbus clients increment
                     * transaction_id per request. A repeated or
                     * lower ID indicates replay of old packet.
                     */
                    if (last_txn != 0 &&
                        hdr.modbus.transaction_id <= last_txn) {
                        mark_replay();
                    } else {
                        /* Legitimate — update register with
                         * current transaction ID */
                        last_transaction_id.write(
                            reg_idx,
                            hdr.modbus.transaction_id
                        );
                    }
                }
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
        packet.emit(hdr.modbus);
        packet.emit(hdr.modbus_pdu);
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
