/* KavachNet P4 Program - Version 5 — COMPLETE
 * Detection Rules:
 *   1. Forged Source     — modbus_source_whitelist table (v3)
 *   2. Replay            — last_transaction_id registers (v4)
 *   3. Suppression       — last_seen_timestamp registers (v5 new)
 *   4. Implausible Value — valid_value_range table (v5 new)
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

/*
 * Alert digest sent to control plane for all detections.
 * Control plane uses alert_type to route to correct
 * reasoning handler.
 */
struct alert_digest_t {
    bit<8>    alert_type;
    bit<48>   src_mac;
    bit<32>   src_ip;
    bit<16>   dst_port;
    bit<16>   transaction_id;
    bit<8>    unit_id;
    bit<16>   register_address;
    bit<16>   value;
}

struct metadata_t {
    bit<1>  is_modbus_tcp;
    bit<1>  alert_triggered;
    bit<8>  alert_type;
    bit<16> modbus_transaction_id;
    bit<8>  modbus_unit_id;
    bit<16> modbus_register;
    bit<16> modbus_value;
    bit<32> reg_index;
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
 *========================================================*/
parser KavachNetParser(
    packet_in packet,
    out headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    state start { transition parse_ethernet; }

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
 * INGRESS — All four detection rules
 *========================================================*/
control KavachNetIngress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    /*
     * REGISTER 1: Replay detection
     * Stores last seen transaction_id per source IP
     * Index = last octet of source IP (0–255)
     */
    register<bit<16>>(256) last_transaction_id;

    /*
     * REGISTER 2: Suppression detection
     * Stores last seen ingress_global_timestamp per Unit ID
     * Index = Modbus Unit ID (1–10 in our testbed)
     * BMv2 provides ingress_global_timestamp in nanoseconds
     * We store it as 48-bit to fit register<bit<48>>
     *
     * Control plane polls this register periodically and
     * flags devices whose timestamp gap exceeds 1,500,000,000 ns
     * (1500ms — our suppression threshold from testbed spec)
     */
    register<bit<48>>(256) last_seen_timestamp;

    /* ── Actions ──────────────────────────────────────── */

    action drop() { mark_to_drop(standard_metadata); }

    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action mark_forged_source() {
        meta.alert_triggered = 1;
        meta.alert_type      = ALERT_FORGED_SOURCE;
    }


    action mark_implausible() {
        meta.alert_triggered = 1;
        meta.alert_type      = ALERT_IMPLAUSIBLE;
    }

    action send_alert_and_drop() {
        digest<alert_digest_t>(1, {
            meta.alert_type,
            hdr.ethernet.srcAddr,
            hdr.ipv4.srcAddr,
            hdr.tcp.dstPort,
            meta.modbus_transaction_id,
            meta.modbus_unit_id,
            meta.modbus_register,
            meta.modbus_value
        });
        mark_to_drop(standard_metadata);
    }

    /* ── Tables ───────────────────────────────────────── */

    /* RULE 1: Forged source whitelist */
    table modbus_source_whitelist {
        key = {
            hdr.ipv4.srcAddr:     exact;
            hdr.ethernet.srcAddr: exact;
        }
        actions = { NoAction; mark_forged_source; }
        default_action = mark_forged_source();
        size = 32;
    }

    /*
     * RULE 4: Implausible value detection
     * Maps register_address to (min_value, max_value)
     * Packets with values outside range are flagged
     *
     * Register address → Valid value range:
     *  0x0001 (track_A_X occupancy):  0x0000–0x0001
     *  0x0002 (track_X_B occupancy):  0x0000–0x0001
     *  0x0003 (track_X_C occupancy):  0x0000–0x0001
     *  0x0010 (junction point cmd):   0x0000 or 0xFF00 only
     *  0x0011 (junction point cfm):   0x0000 or 0xFF00 only
     *  0x0020 (signal_A aspect):      0x0000–0x0002
     *  0x0021 (signal_B aspect):      0x0000–0x0002
     *  0x0022 (signal_C aspect):      0x0000–0x0002
     *
     * Implementation: table maps register_address to action
     * check_range(min, max) — value outside range triggers alert
     */
    action check_range(bit<16> min_val, bit<16> max_val) {
        /* Flag if value is outside [min_val, max_val] */
        if (meta.modbus_value < min_val ||
            meta.modbus_value > max_val) {
            mark_implausible();
        }
    }

    action check_binary() {
        /* For point machine registers: only 0x0000 or 0xFF00 valid */
        if (meta.modbus_value != 0x0000 &&
            meta.modbus_value != 0xFF00) {
            mark_implausible();
        }
    }

    action skip_range_check() {
        /* Register not in our monitored set — allow through */
    }

    table valid_value_range {
        key = {
            meta.modbus_register: exact;
        }
        actions = {
            check_range;
            check_binary;
            skip_range_check;
        }
        default_action = skip_range_check();
        size = 32;
    }

    /* L2 MAC forwarding */
    table mac_forward {
        key = { hdr.ethernet.dstAddr: exact; }
        actions = { forward; drop; }
        default_action = drop();
        size = 16;
    }

    /* ── Apply block ──────────────────────────────────── */
    apply {
        meta.is_modbus_tcp        = 0;
        meta.alert_triggered      = 0;
        meta.alert_type           = 0;
        meta.modbus_transaction_id = 0;
        meta.modbus_unit_id        = 0;
        meta.modbus_register       = 0;
        meta.modbus_value          = 0;

        if (hdr.tcp.isValid() &&
            hdr.tcp.dstPort == MODBUS_PORT) {

            meta.is_modbus_tcp = 1;

            /* RULE 1: Forged Source */
            modbus_source_whitelist.apply();

            if (meta.alert_triggered == 0 &&
                hdr.modbus.isValid() &&
                hdr.modbus_pdu.isValid()) {

                /* Extract Modbus metadata */
                meta.modbus_transaction_id =
                    hdr.modbus.transaction_id;
                meta.modbus_unit_id  = hdr.modbus.unit_id;
                meta.modbus_register =
                    hdr.modbus_pdu.register_address;
                meta.modbus_value    = hdr.modbus_pdu.value;
                meta.reg_index =
                    (bit<32>)(hdr.ipv4.srcAddr & 0xFF);

                /* RULE 2: Replay detection */
                bit<16> last_txn;
                last_transaction_id.read(
                    last_txn, meta.reg_index);
                if (last_txn != 0 &&
                    hdr.modbus.transaction_id <= last_txn) {
                    meta.alert_triggered = 1;
                    meta.alert_type      = ALERT_REPLAY;
                } else {
                    last_transaction_id.write(
                        meta.reg_index,
                        hdr.modbus.transaction_id);
                }
                /* RULE 3: Suppression — update timestamp

                 * Record ingress timestamp for this Unit ID
                 * Control plane polls and checks for silence
                 * We store in register indexed by Unit ID
                 */
                if (meta.alert_triggered == 0) {
                    bit<32> unit_idx =
                        (bit<32>)hdr.modbus.unit_id;
                    last_seen_timestamp.write(
                        unit_idx,
                        (bit<48>)standard_metadata
                            .ingress_global_timestamp
                    );
                }

                /* RULE 4: Implausible Value */
                if (meta.alert_triggered == 0) {
                    valid_value_range.apply();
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
