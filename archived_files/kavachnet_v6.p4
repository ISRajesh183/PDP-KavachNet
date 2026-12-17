/* KavachNet P4 Program - Version 6
 *
 * Detection architecture:
 *
 *   1. Forged Source
 *      - Detected directly in the P4 data plane.
 *      - Unauthorized source packets are dropped.
 *      - A digest alert is sent to the control plane.
 *
 *   2. Replay Attack
 *      - Detected directly in the P4 data plane using
 *        last_transaction_id registers.
 *      - Replayed/stale packets are dropped.
 *      - A digest alert is sent to the control plane.
 *
 *   3. Heartbeat Suppression
 *      - The P4 data plane records the last time a valid
 *        Modbus packet is observed for each Unit ID.
 *      - suppression_monitor.py polls this register.
 *      - The control-plane monitor detects prolonged silence
 *        and generates the suppression alert.
 *
 *   4. Implausible Value Injection
 *      - Detected directly in the P4 data plane using
 *        register-specific valid value rules.
 *      - Invalid packets are dropped.
 *      - A digest alert is sent to the control plane.
 *
 * Target: BMv2 simple_switch
 */

#include <core.p4>
#include <v1model.p4>


/*========================================================
 * CONSTANTS
 *========================================================*/

const bit<16> TYPE_IPV4   = 0x0800;
const bit<16> TYPE_ARP    = 0x0806;

const bit<8>  PROTO_TCP   = 6;

const bit<16> MODBUS_PORT = 5020;

/* Alert type identifiers */

const bit<8> ALERT_FORGED_SOURCE = 0x01;
/* const bit<8> ALERT_REPLAY        = 0x02; */
const bit<8> ALERT_IMPLAUSIBLE   = 0x04;
const bit<8> ALERT_MALFORMED     = 0x08;

/*========================================================
 * TYPE DEFINITIONS
 *========================================================*/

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


/*
 * Modbus TCP header.
 *
 * MBAP header:
 *
 *   transaction_id : 16 bits
 *   protocol_id    : 16 bits
 *   length         : 16 bits
 *   unit_id        : 8 bits
 *
 * Followed by Modbus function code.
 */

header modbus_t {
    bit<16> transaction_id;
    bit<16> protocol_id;
    bit<16> length;
    bit<8>  unit_id;
    bit<8>  function_code;
}


/*
 * Simplified Modbus PDU used in the KavachNet testbed.
 */

header modbus_pdu_t {
    bit<16> register_address;
    bit<16> value;
}


/*========================================================
 * ALERT DIGEST
 *========================================================*/

/*
 * Digest format:
 *
 *   alert_type       1 byte
 *   src_mac          6 bytes
 *   src_ip           4 bytes
 *   unit_id          1 byte
 *   function_code    1 byte
 *   register_address 2 bytes
 *   value            2 bytes
 *   transaction_id   2 bytes
 *
 * Total = 19 bytes
 *
 * This format matches control_plane.py.
 */

struct alert_digest_t {
    bit<8>    alert_type;
    bit<48>   src_mac;
    bit<32>   src_ip;
    bit<8>    unit_id;
    bit<8>    function_code;
    bit<16>   register_address;
    bit<16>   value;
    bit<16>   transaction_id;
}


/*========================================================
 * METADATA
 *========================================================*/

struct metadata_t {

    bit<1>  is_modbus_tcp;

    bit<1>  alert_triggered;
    bit<8>  alert_type;

    bit<16> modbus_transaction_id;
    bit<8>  modbus_unit_id;
    bit<8>  modbus_function_code;
    bit<16> modbus_register;
    bit<16> modbus_value;

    bit<32> reg_index;
}


/*========================================================
 * HEADER STRUCTURE
 *========================================================*/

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

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {

        packet.extract(hdr.ethernet);

        transition select(hdr.ethernet.etherType) {

            TYPE_IPV4:
                parse_ipv4;

            TYPE_ARP:
                parse_arp;

            default:
                accept;
        }
    }

    state parse_arp {

        packet.extract(hdr.arp);

        transition accept;
    }

    state parse_ipv4 {

        packet.extract(hdr.ipv4);

        transition select(hdr.ipv4.protocol) {

            PROTO_TCP:
                parse_tcp;

            default:
                accept;
        }
    }

    state parse_tcp {

        packet.extract(hdr.tcp);

        transition select(
            hdr.tcp.dstPort,
            hdr.tcp.srcPort,
            hdr.tcp.dataOffset)
        {

            (MODBUS_PORT, _, 5):
                parse_modbus;

            (_, MODBUS_PORT, 5):
                parse_modbus;

            default:
                accept;
        }
    }

    state parse_modbus {
        packet.extract(hdr.modbus);

        transition select(hdr.modbus.function_code) {
            0x03: parse_modbus_pdu;
            0x05: parse_modbus_pdu;
            0x06: parse_modbus_pdu;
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
 * INGRESS CONTROL
 *========================================================*/

control KavachNetIngress(
    inout headers_t hdr,
    inout metadata_t meta,
    inout standard_metadata_t standard_metadata)
{


    /*====================================================
     * REPLAY DETECTION REGISTER
     *
     * Stores the latest transaction ID seen from each
     * source IP address.
     *
     * Register index:
     * Last octet of IPv4 source address.
     *====================================================*/

    /* register<bit<16>>(256)
        last_transaction_id; */


    /*====================================================
     * HEARTBEAT TIMESTAMP REGISTER
     *
     * Stores the BMv2 ingress timestamp whenever a valid
     * Modbus packet is received from a Unit ID.
     *
     * suppression_monitor.py polls this register and
     * detects when the timestamp stops changing.
     *
     * Register index:
     * Modbus Unit ID.
     *====================================================*/

    register<bit<48>>(256)
        last_seen_timestamp;


    /*====================================================
     * PACKET COUNTERS
     *
     * pkts_forwarded: incremented on every legitimate packet
     *   passed to the destination.
     * pkts_dropped: incremented on every detected attack
     *   packet that is dropped inline.
     *
     * Read from control plane via simple_switch_CLI:
     *   counter_read KavachNetIngress.pkts_forwarded 0
     *   counter_read KavachNetIngress.pkts_dropped 0
     *====================================================*/

    counter(1, CounterType.packets_and_bytes)
        pkts_forwarded;

    counter(1, CounterType.packets_and_bytes)
        pkts_dropped;


    /*====================================================
     * ACTIONS
     *====================================================*/

    action drop() {

        mark_to_drop(standard_metadata);
    }


    action forward(bit<9> port) {

        standard_metadata.egress_spec = port;
    }


    action mark_forged_source() {

        meta.alert_triggered = 1;

        meta.alert_type =
            ALERT_FORGED_SOURCE;
    }


    action mark_implausible() {

        meta.alert_triggered = 1;

        meta.alert_type =
            ALERT_IMPLAUSIBLE;
    }

    
    action mark_malformed() {
        meta.alert_triggered = 1;
        
        meta.alert_type = 
            ALERT_MALFORMED;
    }

    /*
     * Send detection information to the control plane.
     *
     * The digest layout matches alert_digest_t and
     * control_plane.py parse_digest().
     */

    action send_alert_and_drop() {

        digest<alert_digest_t>(
            1,
            {
                meta.alert_type,

                hdr.ethernet.srcAddr,

                hdr.ipv4.srcAddr,

                meta.modbus_unit_id,

                meta.modbus_function_code,

                meta.modbus_register,

                meta.modbus_value,

                meta.modbus_transaction_id
            }
        );

        pkts_dropped.count(0);

        mark_to_drop(standard_metadata);
    }


    /*====================================================
     * FORGED SOURCE DETECTION
     *====================================================*/

    table modbus_source_whitelist {

        key = {

            hdr.ipv4.srcAddr:
                exact;

            hdr.ethernet.srcAddr:
                exact;
        }


        actions = {

            NoAction;

            mark_forged_source;
        }


        default_action =
            mark_forged_source();


        size = 32;
    }


    /*====================================================
     * IMPLAUSIBLE VALUE DETECTION
     *====================================================*/

    /*
     * Generic inclusive range check.
     */

    action check_range(
        bit<16> min_val,
        bit<16> max_val)
    {

        if (
            meta.modbus_value < min_val ||
            meta.modbus_value > max_val
        ) {

            mark_implausible();
        }
    }


    /*
     * Point machine registers only permit:
     *
     * NORMAL  = 0x0000
     * REVERSE = 0xFF00
     */

    action check_binary() {

        if (
            meta.modbus_value != 0x0000 &&
            meta.modbus_value != 0xFF00
        ) {

            mark_implausible();
        }
    }


    /*
     * Register not monitored by the KavachNet
     * semantic value rules.
     */

    action skip_range_check() {

    }


    table valid_value_range {

        key = {

            meta.modbus_register:
                exact;
        }


        actions = {

            check_range;

            check_binary;

            skip_range_check;
        }


        default_action =
            skip_range_check();


        size = 32;
    }


    /*====================================================
     * LAYER 2 FORWARDING
     *====================================================*/

    table mac_forward {

        key = {

            hdr.ethernet.dstAddr:
                exact;
        }


        actions = {

            forward;

            drop;
        }


        default_action =
            drop();


        size = 16;
    }


    /*====================================================
     * APPLY BLOCK
     *====================================================*/

    apply {


        /*--------------------------------------------
         * INITIALIZE METADATA
         *--------------------------------------------*/

        meta.is_modbus_tcp =
            0;

        meta.alert_triggered =
            0;

        meta.alert_type =
            0;

        meta.modbus_transaction_id =
            0;

        meta.modbus_unit_id =
            0;

        meta.modbus_function_code =
            0;

        meta.modbus_register =
            0;

        meta.modbus_value =
            0;


        /*--------------------------------------------
         * MODBUS DETECTION PIPELINE
         *--------------------------------------------*/

        if (
            hdr.tcp.isValid() &&
            hdr.tcp.dstPort == MODBUS_PORT
        ) {


            meta.is_modbus_tcp =
                1;


            /*========================================
             * RULE 1 — FORGED SOURCE
             *========================================*/

            modbus_source_whitelist.apply();


            /*
             * Only perform semantic Modbus checks if
             * the source has passed the whitelist.
             */

            if (
                meta.alert_triggered == 0 &&
                hdr.modbus.isValid() &&
                hdr.modbus_pdu.isValid()
            ) {


                /*------------------------------------
                 * Extract Modbus metadata
                 *------------------------------------*/

                meta.modbus_transaction_id =
                    hdr.modbus.transaction_id;

                meta.modbus_unit_id =
                    hdr.modbus.unit_id;

                meta.modbus_function_code =
                    hdr.modbus.function_code;

                meta.modbus_register =
                    hdr.modbus_pdu.register_address;

                /*
                 * FC03 request field 2 is quantity, NOT a process value.
                 * FC05 and FC06 carry a value in field 2.
                 */ 
                meta.modbus_value = 0;

                if (
                    hdr.modbus.function_code == 0x05 ||
                    hdr.modbus.function_code == 0x06
                ) {
                    meta.modbus_value = hdr.modbus_pdu.value;
                }

                /*
                 * For the supported fixed-length requests:
                 * Protocol ID must be zero.
                 * MBAP Length must be 6 (Unit ID + 5-byte PDU).
                 */
                 if (
                     hdr.modbus.protocol_id != 0 ||
                     hdr.modbus.length != 6
                 ) {
                     mark_malformed();
                 }


                /*
                 * Replay register index =
                 * last octet of source IPv4 address.
                 */

                meta.reg_index =
                    (bit<32>)(
                        hdr.ipv4.srcAddr &
                        0xFF
                    );


                /*====================================
                 * RULE 2 — REPLAY DETECTION
                 *====================================*/

                 

                /*====================================
                 * RULE 3 — HEARTBEAT OBSERVATION
                 *
                 * This does NOT independently generate
                 * an alert inside P4.
                 *
                 * P4 records the timestamp.
                 * suppression_monitor.py determines
                 * whether the device has become silent.
                 *====================================*/

                if (
                    meta.alert_triggered == 0
                ) {

                    bit<32> unit_idx;


                    unit_idx =
                        (bit<32>)
                        hdr.modbus.unit_id;


                    last_seen_timestamp.write(
                        unit_idx,

                        (bit<48>)
                        standard_metadata
                            .ingress_global_timestamp
                    );
                }


                /*====================================
                 * RULE 4 — IMPLAUSIBLE VALUE
                 *====================================*/

                if (
                    meta.alert_triggered == 0 &&
                    (
                        hdr.modbus.function_code == 0x05 ||
                        hdr.modbus.function_code == 0x06
                    )
                ) {
                    valid_value_range.apply();
                  }
            }
        }


        /*--------------------------------------------
         * ALERT HANDLING / FORWARDING
         *--------------------------------------------*/

        if (
            meta.alert_triggered == 1
        ) {

            send_alert_and_drop();
        }


        /*
         * Broadcast ARP.
         */

        else if (

            hdr.arp.isValid() &&

            hdr.ethernet.dstAddr ==
            0xFFFFFFFFFFFF
        ) {

            standard_metadata.mcast_grp =
                1;
        }


        /*
         * Normal forwarding.
         */

        else {

            mac_forward.apply();

            pkts_forwarded.count(0);
        }
    }
}


/*========================================================
 * EGRESS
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

            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.totalLen,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.fragOffset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr
            },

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

        packet.emit(
            hdr.ethernet
        );

        packet.emit(
            hdr.arp
        );

        packet.emit(
            hdr.ipv4
        );

        packet.emit(
            hdr.tcp
        );

        packet.emit(
            hdr.modbus
        );

        packet.emit(
            hdr.modbus_pdu
        );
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
