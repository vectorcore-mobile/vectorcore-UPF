/* GTP-U header structures and constants for the UPF XDP dataplane.
 *
 * All constants independently extracted from TS 29.281 V15.7.0 Rel-15
 * (docs/specs/29281-f70.docx) — see docs/compliance/phase4-xdp-ebpf-dataplane.md
 * for the full quoted extracts and the cross-check against vectorcore-sgw's
 * own ebpf/headers/gtpu.h (same spec, independently re-derived, confirmed
 * to match exactly):
 *   §4.4.2.1/§4.4.2.3: UDP port 2152
 *   §5.1 Figure 5.1-1: octet 1 flag bit positions
 *   §5.1 body text: "version number shall be set to '1'"; PT discriminates
 *     GTP (PT=1) vs GTP' (PT=0)
 *   §5.1 NOTE 0: spare bit (bit 4) "shall not [be] evaluate[d]" by receiver
 *   Table 6.1-1: message type codes
 */
#pragma once

#include <linux/types.h>

/* UDP port per TS 29.281 §4.4.2.1: "The [port] number for GTP-U request
 * messages is 2152. It is the registered port number for GTP-U." */
#define GTP_UDP_PORT  2152u

/*
 * Octet 1 flag bit masks per TS 29.281 §5.1 Figure 5.1-1.
 * 3GPP bit numbering: bit 8 = MSB.
 *
 *   Bits 8-6: Version (3 bits)
 *   Bit  5:   PT (Protocol Type)
 *   Bit  4:   (*) spare — receiver shall not evaluate (NOTE 0)
 *   Bit  3:   E (Extension Header flag)
 *   Bit  2:   S (Sequence Number flag)
 *   Bit  1:   PN (N-PDU Number flag)
 *
 * Version=1: bits 8-6 = 001 -> 0x20. PT=1 for GTP-U: bit 5 = 1 -> 0x10.
 */
#define GTP_VERSION_MASK  0xE0u
#define GTP_VERSION_VAL   0x20u
#define GTP_PT_FLAG       0x10u
/* Spare bit (0x08, bit 4) deliberately not checked, per NOTE 0. */
#define GTP_E_FLAG        0x04u
#define GTP_S_FLAG        0x02u
#define GTP_PN_FLAG       0x01u

/* Fast-path invariant check: version(3b)+PT(1b) = bits 8-5 = 0xF0. */
#define GTP_VPTMASK  0xF0u
#define GTP_VPTVAL   0x30u

/* Message type codes per TS 29.281 Table 6.1-1 "Messages in GTP-U". */
#define GTPU_ECHO_REQUEST      1u
#define GTPU_ECHO_RESPONSE     2u
#define GTPU_ERROR_INDICATION  26u
#define GTPU_END_MARKER        254u
#define GTPU_G_PDU             255u

/* GTP-U mandatory 8-byte header per TS 29.281 §5.1 Figure 5.1-1. */
struct gtpuhdr {
    __u8   flags;           /* octet 1 */
    __u8   message_type;    /* octet 2 */
    __be16 message_length;  /* octets 3-4: payload length after mandatory 8-byte header */
    __be32 teid;             /* octets 5-8 */
} __attribute__((packed));

/* Per-rule packet/byte counters. */
struct upf_rule_stats {
    __u64 packets;
    __u64 bytes;
};
