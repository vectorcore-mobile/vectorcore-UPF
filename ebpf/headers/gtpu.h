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

/* Optional fields (audit H-5). TS 29.281 §5.1 Figure 5.1-1 octets 9-12:
 * "Sequence Number (1st Octet)", "Sequence Number (2nd Octet)", "N-PDU
 * Number", "Next Extension Header Type"; NOTE 4: "This field shall be
 * present if and only if any one or more of the S, PN and E flags are
 * set." NOTE 3: the Next Extension Header Type "shall only be evaluated
 * when indicated by the E flag set to 1". */
#define GTP_OPT_LEN           4u
#define GTP_NEXT_EXT_TYPE_OFF 11u  /* octet 12, 0-based from the header start */

/* Extension headers, TS 29.281 §5.2.1:
 *   Figure 5.2.1-1: octet 1 "Extension Header Length", octet m+1 "Next
 *   Extension Header Type"; "The Extension Header Length field specifies
 *   the length of the particular Extension header in 4 octets units" and
 *   "m+1 = n*4 octets, where n is a positive integer" (so n = 0 is
 *   malformed).
 *   Figure 5.2.1-3: "0000 0000 | No more extension headers".
 *   Figure 5.2.1-2, bits 8 and 7: "1 0 | Comprehension of this extension
 *   header is required by the Endpoint Receiver ..." and "1 1 |
 *   Comprehension of this header type is required by recipient". This UPF
 *   is the Endpoint Receiver of uplink G-PDUs, so an unknown type with
 *   bit 8 set must be understood; bit 8 clear ("0 0", "0 1") is
 *   "Comprehension of this extension header is not required". */
#define GTP_EXT_UNIT                4u
#define GTP_EXT_NONE                0x00u
#define GTP_EXT_COMPREHENSION_REQ   0x80u  /* bit 8 */

/* Extension header types with bit 8 set that Figure 5.2.1-3 defines for
 * the user plane — known to this receiver, so skipped by length rather
 * than treated as unknown:
 *   "1000 0001 | RAN Container"
 *   "1000 0010 | Long PDCP PDU Number. See NOTE 3."
 *   "1000 0011 | Xw RAN Container"
 *   "1000 0100 | NR RAN Container"
 *   "1000 0101 | PDU Session Container. See NOTE 4."
 *   "1100 0000 | PDCP PDU Number [4]-[5]. See NOTE 1."
 * The types with bit 8 clear (0x03, 0x20, 0x40) need no list: they are
 * skipped whether known or not. "1100 0001"/"1100 0010" are "Reserved -
 * Control Plane only" and §5.2.2 says they "are not used in the GTP user
 * plane", so they are treated as unknown. */
#define GTP_EXT_RAN_CONTAINER       0x81u
#define GTP_EXT_LONG_PDCP_PDU_OLD   0x82u
#define GTP_EXT_XW_RAN_CONTAINER    0x83u
#define GTP_EXT_NR_RAN_CONTAINER    0x84u
#define GTP_EXT_PDU_SESSION_CONT    0x85u
#define GTP_EXT_PDCP_PDU_NUMBER     0xC0u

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
