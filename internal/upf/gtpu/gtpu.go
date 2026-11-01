// Package gtpu is the UPF's GTP-U signalling endpoint on its S5/S8-U
// address: it answers GTP-U Echo Requests per TS 29.281 Rel-15 §7.2.1/
// §7.2.2. G-PDUs never reach it on the fast path — the XDP program
// (ebpf/xdp_upf_gtpu.c handle_uplink) consumes every fast-pathable G-PDU
// and XDP_PASSes every other GTP-U message type to the kernel stack, where
// this package's socket receives it.
//
// Interop: vectorcore-sgw's SGW-U probes every FAR outer-header peer
// (internal/sgwu/gtpu/path_prober.go, sendEchoLocked) — including this
// UPF's S5/S8-U address — and only accepts an Echo Response whose source
// IP is the probed peer and whose Sequence Number matches its request
// (RecordEchoResponse). Responder must therefore be bound to that exact
// address, not a wildcard — which is also what TS 29.281 Rel-15
// §4.4.3.2 requires: "The IP Source Address shall be copied from the IP
// destination address of the GTP request message to which this GTPU
// entity is replying."
//
// It is also the slow path for the one G-PDU shape the fast path does
// not decapsulate (audit H-5): one carrying an extension header of
// unknown type marked comprehension-required (the XDP program walks
// extension chains of any length). For an unknown comprehension-required extension header
// in a G-PDU or a request, §5.2.1 requires this endpoint to "send a
// Supported Extension Headers Notification to the originator of the
// GTP-PDU, discard the message and log an error"; this package does all
// three (the log rate-limited, see warnLimited).
//
// It also returns Error Indications (§7.3.1, audit C-5): "When a GTP-U
// node receives a G-PDU for which no EPS Bearer context ... exists, the
// GTP-U node shall discard the G-PDU. If the TEID of the incoming G-PDU is
// different from the value 'all zeros' the GTP-U node shall also return a
// GTP error indication to the originating node." Whether a context exists
// is answered by PFCP state (SetKnownTEID). Such a G-PDU reaches this
// package either on the socket (dataplane.unknown_teid: punt, or no XDP
// dataplane) or as an XDP report (unknown_teid: drop, see
// RunUnknownTEIDReports).
//
// Out of scope here (see docs/compliance/c5-gtpu-echo-responder.md): this
// UPF originating its own Echo Requests for path-failure detection, which
// is part of audit H-1.
package gtpu

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"vectorcore-upf/internal/panicguard"
)

// Port is the GTP-U UDP port — TS 29.281 Rel-15 §4.4.2.1: "The UDP
// Destination Port number for GTP-U request messages is 2152. It is the
// registered port number for GTP-U."
const Port = 2152

// Message types — TS 29.281 Rel-15 Table 6.1-1: "1 | Echo Request",
// "2 | Echo Response".
const (
	MsgTypeEchoRequest  uint8 = 1
	MsgTypeEchoResponse uint8 = 2
	// MsgTypeErrorIndication — Table 6.1-1: "26 | Error Indication".
	MsgTypeErrorIndication uint8 = 26
	// MsgTypeSupportedExtHeadersNotification — Table 6.1-1: "31 |
	// Supported Extension Headers Notification".
	MsgTypeSupportedExtHeadersNotification uint8 = 31
	// MsgTypeGPDU — Table 6.1-1: "255 | G-PDU".
	MsgTypeGPDU uint8 = 255
)

// IETypeRecovery — TS 29.281 Rel-15 Table 8.1-1: "14 | TV | Recovery |
// 8.2"; Figure 8.2-1: octet 1 "Type = 14 (Decimal)", octet 2 "Restart
// counter".
const IETypeRecovery uint8 = 14

// IETypeTEIDDataI — TS 29.281 Rel-15 Table 8.1-1: "16 | TV | Tunnel
// Endpoint Identifier Data I | 8.3"; Figure 8.3-1: octet 1 "Type = 16
// (Decimal)", octets 2-5 "Tunnel Endpoint Identifier Data I".
const IETypeTEIDDataI uint8 = 16

// IETypeGTPUPeerAddress — TS 29.281 Rel-15 Table 8.1-1: "133 | TLV | GSN
// Address. See NOTE 1. | 8.4" (NOTE 1: "This IE is named as " GTP-U Peer
// Address" in the rest of this specification."); Figure 8.4-1: octet 1
// "Type = 133 (Decimal)", octets 2-3 "Length", octets 4-n "IPv4 or IPv6
// Address"; §8.4: "The Length field may have only two values (4 or 16)".
const IETypeGTPUPeerAddress uint8 = 133

// IETypeExtensionHeaderTypeList — TS 29.281 Rel-15 Table 8.1-1: "141 |
// TLV | Extension Header Type List | 8.5"; Figure 8.5-1: octet 1 "Type =
// 141 (Decimal)", octet 2 "Length (value= n)", octets 3-n+2 "Extension
// types list"; §8.5 "The length field is set to the number of extension
// header types included."
const IETypeExtensionHeaderTypeList uint8 = 141

// Header octet-1 fields — TS 29.281 Rel-15 Figure 5.1-1, octet 1 bits
// 8..1: "Version | PT | (*) | E | S | PN".
const (
	flagVersionMask uint8 = 0xE0 // bits 8-6: Version
	flagVersion1    uint8 = 0x20 // §5.1: "The version number shall be set to '1'."
	flagPT          uint8 = 0x10 // bit 5: PT, "GTP (when PT is '1')"
	flagE           uint8 = 0x04 // bit 3: Extension Header flag
	flagS           uint8 = 0x02 // bit 2: Sequence number flag
	flagPN          uint8 = 0x01 // bit 1: N-PDU Number flag
)

// mandatoryHeaderLen/optionalFieldsLen — Figure 5.1-1: octets 1-8 are
// always present; octets 9-12 (Sequence Number, N-PDU Number, Next
// Extension Header Type) "shall be present if and only if any one or more
// of the S, PN and E flags are set" (NOTE 4).
const (
	mandatoryHeaderLen = 8
	optionalFieldsLen  = 4
)

// nextExtTypeOff is the Next Extension Header Type octet — Figure 5.1-1
// octet 12 ("Next Extension Header Type"), 0-based.
const nextExtTypeOff = 11

// Extension headers — TS 29.281 Rel-15 §5.2.1:
//   - Figure 5.2.1-1: octet 1 "Extension Header Length", octet m+1 "Next
//     Extension Header Type"; "The Extension Header Length field
//     specifies the length of the particular Extension header in 4
//     octets units", "m+1 = n*4 octets, where n is a positive integer".
//   - Figure 5.2.1-3: "0000 0000 | No more extension headers".
//   - Figure 5.2.1-2, bits 8 and 7: "1 0 | Comprehension of this
//     extension header is required by the Endpoint Receiver ..." and
//     "1 1 | Comprehension of this header type is required by recipient";
//     bit 8 clear is "Comprehension of this extension header is not
//     required".
const (
	extUnit                        = 4
	ExtNone                  uint8 = 0x00
	extComprehensionRequired uint8 = 0x80 // bit 8
)

// Comprehension-required types Figure 5.2.1-3 defines for the user plane,
// which this receiver therefore knows and skips by length. These match
// ebpf/headers/gtpu.h's GTP_EXT_* list.
const (
	ExtRANContainer   uint8 = 0x81 // "1000 0001 | RAN Container"
	ExtLongPDCPPDUOld uint8 = 0x82 // "1000 0010 | Long PDCP PDU Number. See NOTE 3."
	ExtXwRANContainer uint8 = 0x83 // "1000 0011 | Xw RAN Container"
	ExtNRRANContainer uint8 = 0x84 // "1000 0100 | NR RAN Container"
	ExtPDUSessionCont uint8 = 0x85 // "1000 0101 | PDU Session Container. See NOTE 4."
	ExtPDCPPDUNumber  uint8 = 0xC0 // "1100 0000 | PDCP PDU Number [4]-[5]. See NOTE 1."
)

// SupportedExtensionTypes are the comprehension-required extension header
// types this UPF accepts (skips by length) as the Endpoint Receiver — the
// list a Supported Extension Headers Notification carries (§7.2.3: "a
// list of supported Extension Headers that the GTP entity on the
// identified IP address can support"). Types with bit 8 clear are not
// listed: §5.2.1 lets a receiver skip any of them, so they never cause a
// discard and a peer needs no permission to send them. Must not be
// modified.
var SupportedExtensionTypes = []uint8{ExtRANContainer, ExtLongPDCPPDUOld, ExtXwRANContainer, ExtNRRANContainer, ExtPDUSessionCont, ExtPDCPPDUNumber}

// ComprehensionRequiredUnknown reports whether t is an extension header
// type this UPF, as the Endpoint Receiver, must understand but does not:
// bit 8 set and not one of the known user-plane types above. "Reserved -
// Control Plane only" types (0xC1, 0xC2) count as unknown: §5.2.2 says
// they "are not used in the GTP user plane".
func ComprehensionRequiredUnknown(t uint8) bool {
	if t&extComprehensionRequired == 0 {
		return false
	}
	for _, k := range SupportedExtensionTypes {
		if t == k {
			return false
		}
	}
	return true
}

// Header is a parsed GTP-U header (mandatory part plus the optional
// Sequence Number when present).
type Header struct {
	E, S, PN bool
	MsgType  uint8
	// Length is the header's Length field — §5.1: "the length in octets
	// of the payload, i.e. the rest of the packet following the mandatory
	// part of the GTP header (that is the first 8 octets)".
	Length uint16
	TEID   uint32
	// Seq is meaningful only when S is set (Figure 5.1-1 NOTE 1).
	Seq uint16
}

// ParseHeader decodes a GTP-U header from untrusted network input. It
// rejects anything that is not GTP (Version 1, PT 1) or whose Length field
// claims more bytes than were received.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < mandatoryHeaderLen {
		return Header{}, fmt.Errorf("gtpu: packet too short: %d bytes", len(b))
	}
	if b[0]&flagVersionMask != flagVersion1 {
		return Header{}, fmt.Errorf("gtpu: unsupported version %d", b[0]>>5)
	}
	if b[0]&flagPT == 0 {
		return Header{}, errors.New("gtpu: PT=0 (GTP'), not GTP-U")
	}
	h := Header{
		E:       b[0]&flagE != 0,
		S:       b[0]&flagS != 0,
		PN:      b[0]&flagPN != 0,
		MsgType: b[1],
		Length:  binary.BigEndian.Uint16(b[2:4]),
		TEID:    binary.BigEndian.Uint32(b[4:8]),
	}
	if mandatoryHeaderLen+int(h.Length) > len(b) {
		return Header{}, fmt.Errorf("gtpu: Length %d exceeds received payload %d", h.Length, len(b)-mandatoryHeaderLen)
	}
	if h.E || h.S || h.PN {
		if h.Length < optionalFieldsLen {
			return Header{}, fmt.Errorf("gtpu: Length %d too short for optional fields", h.Length)
		}
		h.Seq = binary.BigEndian.Uint16(b[8:10])
	}
	return h, nil
}

// ParseExtensions walks the extension header chain of b, whose header h
// was returned by ParseHeader. It returns the chain's types in order and
// the offset of the first payload octet after the whole header. With E
// clear there is no chain (the Next Extension Header Type is not
// evaluated, Figure 5.1-1 NOTE 3). The chain must fit inside the Length
// field, which counts the optional fields and extension headers (§5.1).
func ParseExtensions(b []byte, h Header) ([]uint8, int, error) {
	end := mandatoryHeaderLen + int(h.Length)
	if end > len(b) {
		return nil, 0, fmt.Errorf("gtpu: Length %d exceeds received payload %d", h.Length, len(b)-mandatoryHeaderLen)
	}
	if !h.E && !h.S && !h.PN {
		return nil, mandatoryHeaderLen, nil
	}
	off := mandatoryHeaderLen + optionalFieldsLen
	if off > end {
		return nil, 0, fmt.Errorf("gtpu: Length %d too short for optional fields", h.Length)
	}
	if !h.E {
		return nil, off, nil
	}
	var types []uint8
	for next := b[nextExtTypeOff]; next != ExtNone; {
		types = append(types, next)
		if off >= end {
			return types, 0, fmt.Errorf("gtpu: extension header %#02x truncated", next)
		}
		n := int(b[off]) * extUnit
		if n == 0 {
			return types, 0, fmt.Errorf("gtpu: extension header %#02x has length 0", next)
		}
		if off+n > end {
			return types, 0, fmt.Errorf("gtpu: extension header %#02x (%d octets) exceeds Length", next, n)
		}
		off += n
		next = b[off-1]
	}
	return types, off, nil
}

// MarshalEchoResponse builds an Echo Response per TS 29.281 Rel-15 §7.2.2:
//   - S=1: §5.1 "For the Echo Request, Echo Response, Error Indication and
//     Supported Extension Headers Notification messages, the S flag shall
//     be set to '1'."
//   - TEID=0: §5.1 "The Echo Request/Response ... messages, where the
//     Tunnel Endpoint Identifier shall be set to all zeroes."
//   - Sequence Number: §4.3.1 "The Sequence Number in a signalling
//     response message shall be copied from the signalling request message
//     that the GTP-U entity is replying to." (vectorcore-sgw's
//     RecordEchoResponse matches on it.)
//   - Recovery IE, Restart counter 0: Table 7.2.2-1 "Recovery | Mandatory";
//     §7.2.2 "it shall be set to zero by the sender".
func MarshalEchoResponse(seq uint16) []byte {
	b := make([]byte, mandatoryHeaderLen+optionalFieldsLen+2)
	b[0] = flagVersion1 | flagPT | flagS
	b[1] = MsgTypeEchoResponse
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-mandatoryHeaderLen))
	// b[4:8] TEID = 0
	binary.BigEndian.PutUint16(b[8:10], seq)
	// b[10] N-PDU Number, b[11] Next Extension Header Type: unused, zero
	// (§5.1 "The sender shall set all the bits of the unused fields to zero").
	b[12] = IETypeRecovery
	// b[13] Restart counter = 0
	return b
}

// MarshalSupportedExtHeadersNotification builds a Supported Extension
// Headers Notification per TS 29.281 Rel-15 §7.2.3 listing types:
//   - S=1: §5.1 "For the Echo Request, Echo Response, Error Indication and
//     Supported Extension Headers Notification messages, the S flag shall
//     be set to '1'."
//   - TEID=0: §5.1 "The Echo Request/Response and Supported Extension
//     Headers notification messages, where the Tunnel Endpoint Identifier
//     shall be set to all zeroes."
//   - Sequence Number 0: §4.3.1 "for messages Supported Extension Headers
//     Notification and Error Indication, the Sequence Number shall be
//     ignored by the receiver" — this message has no response to match.
//   - Extension Header Type List IE: Table 7.2.3-1 "Extension Header Type
//     List | Mandatory | 8.5", encoded per Figure 8.5-1.
func MarshalSupportedExtHeadersNotification(types []uint8) []byte {
	b := make([]byte, mandatoryHeaderLen+optionalFieldsLen+2+len(types))
	b[0] = flagVersion1 | flagPT | flagS
	b[1] = MsgTypeSupportedExtHeadersNotification
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-mandatoryHeaderLen))
	// b[4:8] TEID = 0; b[8:12] Sequence Number, N-PDU Number, Next
	// Extension Header Type = 0.
	b[12] = IETypeExtensionHeaderTypeList
	b[13] = uint8(len(types))
	copy(b[14:], types)
	return b
}

// MarshalErrorIndication builds an Error Indication per TS 29.281 Rel-15
// §7.3.1 for a G-PDU that arrived with TEID teid at local address peer:
//   - S=1: §5.1 "For the Echo Request, Echo Response, Error Indication and
//     Supported Extension Headers Notification messages, the S flag shall
//     be set to '1'."
//   - TEID=0: §5.1 "The Error Indication message where the Tunnel Endpoint
//     Identifier shall be set to all zeros."
//   - Sequence Number 0: §4.3.1, ignored by the receiver (as for the
//     Supported Extension Headers Notification).
//   - Table 7.3.1-1: "Tunnel Endpoint Identifier Data I | Mandatory" —
//     §7.3.1 "shall be the TEID fetched from the G-PDU that triggered this
//     procedure"; "GTP-U Peer Address | Mandatory" — "shall be the
//     destination address ... fetched from the original user data message
//     that triggered this procedure". The optional Private Extension is
//     not sent.
//
// peer must be IPv4 or IPv6 (Length 4 or 16, §8.4).
func MarshalErrorIndication(teid uint32, peer netip.Addr) []byte {
	addr := peer.Unmap().AsSlice()
	b := make([]byte, mandatoryHeaderLen+optionalFieldsLen+5+3+len(addr))
	b[0] = flagVersion1 | flagPT | flagS
	b[1] = MsgTypeErrorIndication
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-mandatoryHeaderLen))
	// b[4:8] TEID = 0; b[8:12] Sequence Number, N-PDU Number, Next
	// Extension Header Type = 0.
	b[12] = IETypeTEIDDataI
	binary.BigEndian.PutUint32(b[13:17], teid)
	b[17] = IETypeGTPUPeerAddress
	binary.BigEndian.PutUint16(b[18:20], uint16(len(addr)))
	copy(b[20:], addr)
	return b
}

// Responder answers GTP-U Echo Requests on one UDP socket.
type Responder struct {
	conn *net.UDPConn
	log  *slog.Logger
	// peerPort is the UDP destination port of the messages this endpoint
	// originates towards a peer — Supported Extension Headers
	// Notifications (§4.4.2.5) and Error Indications (§4.4.2.4), both "the
	// user plane UDP port (2152)": Port in production; tests point it at
	// their own socket.
	peerPort int
	// knownTEID reports whether a G-PDU's TEID has a context (PFCP state).
	// Nil: unknown, so no Error Indication is sent. Set before Serve.
	knownTEID func(uint32) bool
	// errorIndicationAfter is when Error Indications may start (audit
	// H-1). Zero: immediately. Set before Serve.
	errorIndicationAfter time.Time

	// warnLimited state; only Serve's goroutine touches it.
	lastWarn   time.Time
	suppressed int
}

// warnInterval caps slow-path G-PDU warnings at one per interval, so a
// peer sending a stream of them cannot flood the log. Not a 3GPP value.
const warnInterval = time.Second

// Listen binds the responder to addr (this UPF's S5/S8-U IP and Port).
func Listen(addr *net.UDPAddr, log *slog.Logger) (*Responder, error) {
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("gtpu: listen %s: %w", addr, err)
	}
	return &Responder{conn: conn, log: log, peerPort: Port}, nil
}

// SetKnownTEID installs the context lookup used for Error Indications
// (pfcpserver.Server.HasLocalTEID). Call before Serve and
// RunUnknownTEIDReports.
func (r *Responder) SetKnownTEID(f func(uint32) bool) { r.knownTEID = f }

// SetErrorIndicationHoldoff suppresses Error Indications until the given
// time — TS 23.007 Rel-15 §17.1b.1: "The PGW-U shall not send Error
// indication message for a configurable period after an PGW-U restart
// when the PGW-U receives G-PDU not matching any PDRs." This process
// keeps no PFCP state across a restart, so every start is a restart: the
// CP function needs the period to restore its sessions before peers are
// told their tunnels are gone. Call before Serve and
// RunUnknownTEIDReports.
func (r *Responder) SetErrorIndicationHoldoff(until time.Time) { r.errorIndicationAfter = until }

// LocalAddr returns the bound address.
func (r *Responder) LocalAddr() *net.UDPAddr { return r.conn.LocalAddr().(*net.UDPAddr) }

// Serve reads and answers packets until ctx is cancelled.
func (r *Responder) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = r.conn.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, src, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("gtpu: read: %w", err)
		}
		r.handleGuarded(buf[:n], src)
	}
}

// handleGuarded is handle under panicguard (audit M-9): a packet that
// trips a bug is dropped, the responder keeps serving.
func (r *Responder) handleGuarded(pkt []byte, src *net.UDPAddr) {
	defer panicguard.Recover(r.log, "GTP-U packet", "from", src)
	r.handle(pkt, src)
}

// Close closes the socket.
func (r *Responder) Close() error { return r.conn.Close() }

func (r *Responder) handle(pkt []byte, src *net.UDPAddr) {
	h, err := ParseHeader(pkt)
	if err != nil {
		r.log.Debug("GTP-U: malformed packet dropped", "from", src, "error", err)
		return
	}
	if h.MsgType == MsgTypeGPDU {
		r.handleGPDU(pkt, h, src)
		return
	}
	if h.MsgType != MsgTypeEchoRequest {
		r.log.Debug("GTP-U: message type not handled on the signalling socket", "from", src, "msg_type", h.MsgType, "teid", h.TEID)
		return
	}
	// §5.2.1 applies to requests too: an Echo Request with an unknown
	// comprehension-required extension header is not answered.
	types, _, err := ParseExtensions(pkt, h)
	if err != nil {
		r.log.Debug("GTP-U: malformed Echo Request dropped", "from", src, "error", err)
		return
	}
	if t, ok := firstUnknownRequired(types); ok {
		r.rejectUnknownExtension("GTP-U: Echo Request discarded: unsupported extension header marked comprehension required", h, t, src)
		return
	}
	// §4.4.2.2: the response's UDP destination port is the request's
	// source port and its source port the request's destination port —
	// replying on this socket to src satisfies both.
	if _, err := r.conn.WriteToUDP(MarshalEchoResponse(h.Seq), src); err != nil {
		r.log.Warn("GTP-U: Echo Response send failed", "to", src, "error", err)
	}
}

// handleGPDU discards a G-PDU that reached the signalling socket. The XDP
// program punts the unknown-comprehension-required shape here, and with
// unknown_teid_drop off (or no XDP dataplane) every G-PDU with no
// installed rule; the latter gets an Error Indication when PFCP state has
// no context for its TEID. Anything else (a truncated inner packet on a
// known TEID) is only noted at debug level, as before.
func (r *Responder) handleGPDU(pkt []byte, h Header, src *net.UDPAddr) {
	types, _, err := ParseExtensions(pkt, h)
	if err != nil {
		r.log.Debug("GTP-U: malformed G-PDU dropped", "from", src, "teid", h.TEID, "error", err)
		return
	}
	if t, ok := firstUnknownRequired(types); ok {
		r.rejectUnknownExtension("GTP-U: G-PDU discarded: unsupported extension header marked comprehension required", h, t, src)
		return
	}
	// The trigger's destination is this socket's bound address.
	if r.errorIndicationIfUnknown(h.TEID, src.IP, r.LocalAddr().IP) {
		return
	}
	r.log.Debug("GTP-U: G-PDU not handled on the signalling socket", "from", src, "teid", h.TEID)
}

// errorIndicationIfUnknown sends an Error Indication when teid is not all
// zeros and has no context, and reports whether it did. Addressing:
//   - §4.4.3.4: "The IP source address shall be an address of the source
//     GTP-U entity from which the message is originated" — this socket's
//     bound address, the S5/S8-U address every local F-TEID advertises;
//     "The IP destination address for Error Indication shall be the
//     source address of the GTP-PDU that is the cause" (srcIP).
//   - §4.4.2.4: "The UDP destination port for the Error Indication shall
//     be the user plane UDP port (2152)."
//   - GTP-U Peer Address IE: the trigger's destination address (dstIP).
//
// Every such G-PDU gets one (§7.3.1 "shall"); the dataplane's queues bound
// the rate under a flood. Safe for concurrent use (Serve and
// RunUnknownTEIDReports both call it); it logs at debug level only, since
// G-PDUs for a just-deleted session are routine.
func (r *Responder) errorIndicationIfUnknown(teid uint32, srcIP, dstIP net.IP) bool {
	if teid == 0 || r.knownTEID == nil || r.knownTEID(teid) {
		return false
	}
	if time.Now().Before(r.errorIndicationAfter) {
		r.log.Debug("GTP-U: G-PDU for an unknown TEID discarded; Error Indication held off after restart", "from", srcIP, "teid", teid)
		return true
	}
	peer, ok := netip.AddrFromSlice(dstIP)
	if !ok {
		return false
	}
	dst := &net.UDPAddr{IP: srcIP, Port: r.peerPort}
	if _, err := r.conn.WriteToUDP(MarshalErrorIndication(teid, peer), dst); err != nil {
		r.log.Warn("GTP-U: Error Indication send failed", "to", dst, "teid", teid, "error", err)
		return true
	}
	r.log.Debug("GTP-U: G-PDU for an unknown TEID discarded, Error Indication sent", "to", dst, "teid", teid)
	return true
}

// unknownTEIDReportLen is sizeof(struct upf_teid_report) in
// ebpf/xdp_upf_gtpu.c: __u32 teid (host order), __u32 saddr, __u32 daddr
// (network order).
const unknownTEIDReportLen = 12

// UnknownTEIDReport is one unknown-TEID G-PDU the XDP program dropped.
type UnknownTEIDReport struct {
	TEID     uint32
	Src, Dst netip.Addr // the G-PDU's outer IPv4 source and destination
}

// ParseUnknownTEIDReport decodes one upf_teid_rb record.
func ParseUnknownTEIDReport(b []byte) (UnknownTEIDReport, error) {
	if len(b) < unknownTEIDReportLen {
		return UnknownTEIDReport{}, fmt.Errorf("gtpu: unknown-TEID report is %d bytes, want %d", len(b), unknownTEIDReportLen)
	}
	rep := UnknownTEIDReport{
		TEID: binary.NativeEndian.Uint32(b[0:4]),
		Src:  netip.AddrFrom4([4]byte(b[4:8])),
		Dst:  netip.AddrFrom4([4]byte(b[8:12])),
	}
	if rep.TEID == 0 || rep.Src.IsUnspecified() {
		return UnknownTEIDReport{}, fmt.Errorf("gtpu: invalid unknown-TEID report %+v", rep)
	}
	return rep, nil
}

// ReportSource yields raw ring buffer records; Read blocks and fails after
// Close. neigh.NewRingbufSource is the production implementation (a plain
// cilium/ebpf ring buffer reader).
type ReportSource interface {
	Read() ([]byte, error)
	Close() error
}

// RunUnknownTEIDReports turns the XDP program's unknown-TEID reports
// (dataplane.unknown_teid: drop) into Error Indications until ctx is
// cancelled. A report whose destination is not this endpoint's address is
// not for this GTP-U entity and is ignored, as is one whose TEID PFCP
// state knows (installed after the XDP lookup).
func (r *Responder) RunUnknownTEIDReports(ctx context.Context, src ReportSource) error {
	go func() {
		<-ctx.Done()
		_ = src.Close()
	}()
	local, _ := netip.AddrFromSlice(r.LocalAddr().IP)
	local = local.Unmap()
	for {
		rec, err := src.Read()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("gtpu: unknown-TEID reports: %w", err)
		}
		rep, err := ParseUnknownTEIDReport(rec)
		if err != nil {
			r.log.Warn("GTP-U: bad unknown-TEID report from the dataplane", "error", err)
			continue
		}
		if rep.Dst != local {
			continue
		}
		r.errorIndicationIfUnknown(rep.TEID, rep.Src.AsSlice(), rep.Dst.AsSlice())
	}
}

func firstUnknownRequired(types []uint8) (uint8, bool) {
	for _, t := range types {
		if ComprehensionRequiredUnknown(t) {
			return t, true
		}
	}
	return 0, false
}

// rejectUnknownExtension does what §5.2.1 requires for a G-PDU or request
// carrying extension header type t: "send a Supported Extension Headers
// Notification to the originator of the GTP-PDU, discard the message and
// log an error". The message is discarded by the caller not handling it
// further. Addressing:
//   - §4.4.3.5: the IP source address is "copied from the IP destination
//     address of the GTP message that triggered" it — this socket is bound
//     to exactly that address — and the IP destination address is
//     "copied from the IP source address" of the trigger (src.IP).
//   - §4.4.2.5: "The UDP destination port for the Supported Extension
//     Headers Notification shall be the user plane UDP port (2152)", not
//     the trigger's source port.
//
// Every trigger gets a notification: §5.2.1 says "shall", and the reply
// is smaller than any trigger, so a spoofed source gains no amplification.
func (r *Responder) rejectUnknownExtension(msg string, h Header, t uint8, src *net.UDPAddr) {
	dst := &net.UDPAddr{IP: src.IP, Port: r.peerPort}
	if _, err := r.conn.WriteToUDP(MarshalSupportedExtHeadersNotification(SupportedExtensionTypes), dst); err != nil {
		r.log.Warn("GTP-U: Supported Extension Headers Notification send failed", "to", dst, "error", err)
	}
	r.warnLimited(msg, "from", src, "teid", h.TEID, "extension_type", fmt.Sprintf("%#02x", t))
}

func (r *Responder) warnLimited(msg string, args ...any) {
	now := time.Now()
	if !r.lastWarn.IsZero() && now.Sub(r.lastWarn) < warnInterval {
		r.suppressed++
		return
	}
	if r.suppressed > 0 {
		args = append(args, "suppressed_since_last", r.suppressed)
	}
	r.lastWarn, r.suppressed = now, 0
	r.log.Warn(msg, args...)
}
