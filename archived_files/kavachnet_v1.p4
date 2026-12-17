/* KavachNet P4 Program - Version 1
 * Pure parser and forwarder for Modbus TCP traffic
 * No detection rules yet - confirms traffic flows through BMv2
 * Target: BMv2 simple_switch
 */

#include <core.p4>
#include <v1model.p4>

/*========================================================
 * CONSTANTS
 *========================================================*/
const bit<16> TYPE_IPV4  = 0x0800;
const bit<8>  PROTO_TCP  = 6;
const bit<16> MODBUS_PORT = 5020;

/*========================================================
 * HEADERS
 *========================================================*/

typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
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

/* Modbus TCP Application Data Unit (ADU)
 * MBAP Header: transaction_id(2) + protocol_id(2) + 
 *              length(2) + unit_id(1)
 * PDU:         function_code(1)
 */
header modbus_t {
    bit<16> transaction_id;   // increments per request
    bit<16> protocol_id;      // always 0x0000 for Modbus
    bit<16> length;           // remaining bytes
    bit<8>  unit_id;          // device address (1-10)
    bit<8>  function_code;    // 0x03=read, 0x05=write coil
}

/* Modbus PDU payload for read/write operations
 * register_address(2) + value(2)
 */
header modbus_pdu_t {
    bit<16> register_address;
    bit<16> value;
}

struct metadata_t {
    bit<1>  is_modbus;        // 1 if packet is Modbus TCP
    bit<8>  modbus_unit_id;   // which device sent this
    bit<8>  modbus_fc;        // function code
    bit<16> modbus_register;  // register address
    bit<16> modbus_value;     // register value
}

struct headers_t {
    ethernet_t   ethernet;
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
    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default:   accept;
        }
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
        /* Only parse Modbus if destination or source port is 5020 */
        transition select(hdr.tcp.dstPort, hdr.tcp.srcPort) {
            (MODBUS_PORT, _): parse_modbus;
            (_, MODBUS_PORT): parse_modbus;
            default:          accept;
        }
    }

    state parse_modbus {
        packet.extract(hdr.modbus);
        /* Only parse PDU for read (0x03) and write coil (0x05) */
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

/*========================================================
 * CHECKSUM VERIFICATION
 *========================================================*/

control KavachNetVerifyChecksum(
    inout headers_t hdr,
    inout metadata_t meta)
{
    apply { }
}

/*========================================================
 * INGRESS PROCESSING
 *========================================================*/

control KavachNetIngress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    /* Forward to port 2 (CIU server) for all Modbus traffic
     * Forward to port 1 (bridge) for responses
     * Drop everything else
     */
    action forward_to_ciu() {
        standard_metadata.egress_spec = 2;
    }

    action forward_to_bridge() {
        standard_metadata.egress_spec = 1;
    }

    action drop_packet() {
        mark_to_drop(standard_metadata);
    }

    /* Extract metadata from parsed Modbus headers */
    action extract_modbus_metadata() {
        meta.is_modbus       = 1;
        meta.modbus_unit_id  = hdr.modbus.unit_id;
        meta.modbus_fc       = hdr.modbus.function_code;
        meta.modbus_register = hdr.modbus_pdu.register_address;
        meta.modbus_value    = hdr.modbus_pdu.value;
    }

    apply {
        if (hdr.modbus.isValid() && hdr.modbus_pdu.isValid()) {
            extract_modbus_metadata();
            /* Route based on direction:
             * Bridge (port 1) sending to CIU (port 2) = dstPort 5020
             * CIU (port 2) responding to Bridge (port 1) = srcPort 5020
             */
            if (hdr.tcp.dstPort == MODBUS_PORT) {
                forward_to_ciu();
            } else {
                forward_to_bridge();
            }
        } else if (hdr.ipv4.isValid()) {
            /* Non-Modbus IP traffic - forward normally */
            if (hdr.tcp.dstPort == MODBUS_PORT) {
                forward_to_ciu();
            } else {
                forward_to_bridge();
            }
        } else {
            drop_packet();
        }
    }
}

/*========================================================
 * EGRESS PROCESSING
 *========================================================*/

control KavachNetEgress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{
    apply { }
}

/*========================================================
 * CHECKSUM COMPUTATION
 *========================================================*/

control KavachNetComputeChecksum(
    inout headers_t hdr,
    inout metadata_t meta)
{
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

/*========================================================
 * DEPARSER
 *========================================================*/

control KavachNetDeparser(
    packet_out packet,
    in headers_t hdr)
{
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.modbus);
        packet.emit(hdr.modbus_pdu);
    }
}

/*========================================================
 * SWITCH INSTANTIATION
 *========================================================*/

V1Switch(
    KavachNetParser(),
    KavachNetVerifyChecksum(),
    KavachNetIngress(),
    KavachNetEgress(),
    KavachNetComputeChecksum(),
    KavachNetDeparser()
) main;
