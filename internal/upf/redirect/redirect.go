// Package redirect enforces HTTP traffic redirection in the UP function
// (audit C-4; TS 29.244 Rel-15 §5.4.7, see
// docs/compliance/c4-final-unit-indication.md). An uplink rule whose FAR
// carries Redirect Information compiles to ACTION_REDIRECT
// (internal/dataplane/bpf); the XDP program hands that rule's TCP/80
// frames, still GTP-U encapsulated, to upf_redirect_rb, and this package
// answers them with an HTTP redirect to the FAR's redirect destination.
// §5.4.7: "For HTTP traffic redirection, the Redirection Address Type
// shall be set to "URL" and the CP function shall set the Destination
// Interface IE in the FAR to "Access" (to forward the HTTP response
// message with a status code indicating redirect)."
//
// The responder is stateless. It plays the origin server's side of the
// TCP connection (RFC 9293) with an initial sequence number derived from
// the connection's addresses and ports by a keyed hash, so it can check
// any later segment of the connection without remembering it:
//   - SYN: answered with SYN-ACK.
//   - data acknowledging our SYN-ACK (the HTTP request): answered with one
//     segment carrying "HTTP/1.1 302 Found" and a Location header, with
//     FIN set, so the connection closes after the response.
//   - FIN after that: acknowledged.
//   - a segment of a connection this responder did not open (one opened
//     before the restriction started): answered with RST, so the client
//     reconnects and is redirected.
//   - RST and bare ACKs: ignored.
//
// Responses are built as downlink GTP-U frames toward the session's
// access peer (the PFCP downlink FAR's Outer Header Creation) and sent
// back out the S5/S8-U interface with XDP_TX (xdp_reinject_tx, the
// header-enrichment downlink path), with the received frame's Ethernet
// addresses swapped. HTTPS cannot be redirected this way; that traffic is
// dropped by the dataplane (RFC 4006 §5.6.2 asks for the redirect "if
// possible").
//
// Non-3GPP constants (rule C16 covers 3GPP values only): TCP flags and the
// MSS option from RFC 9293 §3.1, HTTP 302 from RFC 9110 §15.4.3. The
// GTP-U and IP framing match ebpf/xdp_upf_gtpu.c's downlink encapsulation.
package redirect

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"vectorcore-upf/internal/panicguard"
	"vectorcore-upf/internal/pfcp/ie"
)

// Target is what the PFCP session state says about the session a
// redirected frame belongs to: the redirect destination (the effective
// uplink FAR's Redirect Information) and where downlink GTP-U goes (the
// downlink FAR's Outer Header Creation).
type Target struct {
	Redirect ie.RedirectInformation
	PeerTEID uint32
	PeerIPv4 netip.Addr
}

// Targets looks up the Target for an uplink TEID. It must read PFCP state
// (rule C21) — see pfcpserver.Server.RedirectTarget.
type Targets interface {
	RedirectTarget(teid uint32) (Target, bool)
}

// FrameReader and FrameWriter are the ring buffer and the XDP_TX
// re-injection (enrichrunner.RingbufSocket and LiveFrameTXSocket).
type FrameReader interface {
	ReadFrame() ([]byte, error)
}

type FrameWriter interface {
	WriteFrame([]byte) error
}

// Responder answers redirected frames.
type Responder struct {
	targets Targets
	key     [32]byte
	log     *slog.Logger
}

// New creates a Responder with a random ISN key.
func New(targets Targets, log *slog.Logger) *Responder {
	r := &Responder{targets: targets, log: log}
	if _, err := rand.Read(r.key[:]); err != nil {
		panic(fmt.Sprintf("redirect: random ISN key: %v", err))
	}
	return r
}

// Run answers frames from rx on tx until rx fails.
func (r *Responder) Run(rx FrameReader, tx FrameWriter) error {
	for {
		raw, err := rx.ReadFrame()
		if err != nil {
			return err
		}
		out, err := r.respondGuarded(raw)
		if err != nil {
			r.log.Debug("redirect: frame not answered", "reason", err)
			continue
		}
		if out == nil {
			continue
		}
		if err := tx.WriteFrame(out); err != nil {
			r.log.Warn("redirect: response transmit failed", "error", err)
		}
	}
}

// respondGuarded is Respond under panicguard (audit M-9): a frame that
// trips a bug is dropped, the responder keeps running.
func (r *Responder) respondGuarded(raw []byte) (out []byte, err error) {
	defer panicguard.Recover(r.log, "HTTP redirect frame")
	return r.Respond(raw)
}

// TCP flags, RFC 9293 §3.1 Figure 1 control bits.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

// mss is the Maximum Segment Size this responder advertises: room for the
// GTP-U, UDP and outer IPv4 headers (36 octets) on a 1500-octet path
// below the inner IPv6 and TCP headers. An engineering value.
const mss = 1400

// Respond returns the frame answering raw, or nil if raw needs no answer.
func (r *Responder) Respond(raw []byte) ([]byte, error) {
	in, err := parseFrame(raw)
	if err != nil {
		return nil, err
	}
	if in.flags&tcpRST != 0 {
		return nil, nil
	}
	t, ok := r.targets.RedirectTarget(in.teid)
	if !ok {
		return nil, fmt.Errorf("TEID %#x has no redirect FAR", in.teid)
	}
	loc, ok := location(t.Redirect, in.innerV6)
	if !ok {
		return nil, fmt.Errorf("redirect destination %+v cannot be sent as an HTTP Location", t.Redirect)
	}
	resp := httpRedirect(loc)
	isn := r.isn(in)
	// Our side of the connection: SYN at isn, the response at isn+1, our
	// FIN after it; "done" is what the client acknowledges once it has
	// all of that.
	done := isn + 1 + uint32(len(resp)) + 1
	clientNext := in.seq + uint32(len(in.payload))
	if in.flags&tcpFIN != 0 {
		clientNext++
	}
	var seg tcpSegment
	switch {
	case in.flags&tcpSYN != 0:
		if in.flags&tcpACK != 0 {
			return nil, nil
		}
		seg = tcpSegment{seq: isn, ack: in.seq + 1, flags: tcpSYN | tcpACK, mss: mss}
	case in.flags&tcpACK == 0:
		return nil, nil
	case in.ack == isn+1 && len(in.payload) > 0:
		// The request: answer it and close our side.
		seg = tcpSegment{seq: isn + 1, ack: clientNext, flags: tcpACK | tcpPSH | tcpFIN, payload: resp}
	case in.ack == isn+1 && in.flags&tcpFIN != 0:
		// The client closed before sending a request.
		seg = tcpSegment{seq: isn + 1, ack: clientNext, flags: tcpACK | tcpFIN}
	case in.ack == done && in.flags&tcpFIN != 0:
		seg = tcpSegment{seq: done, ack: clientNext, flags: tcpACK}
	case (in.ack == isn+1 || in.ack == done) && len(in.payload) == 0:
		return nil, nil // a bare ACK
	default:
		// A connection this responder did not open (one opened before the
		// restriction started), or data after our response: reset it.
		// RFC 9293 §3.10.7.3: the RST takes its sequence number from the
		// segment's acknowledgment field.
		seg = tcpSegment{seq: in.ack, flags: tcpRST}
	}
	return buildFrame(in, t, seg)
}

// isn derives the initial sequence number for in's connection.
func (r *Responder) isn(in *frame) uint32 {
	m := hmac.New(sha256.New, r.key[:])
	m.Write(in.innerSrc.AsSlice())
	m.Write(in.innerDst.AsSlice())
	var ports [4]byte
	binary.BigEndian.PutUint16(ports[0:2], in.sport)
	binary.BigEndian.PutUint16(ports[2:4], in.dport)
	m.Write(ports[:])
	return binary.BigEndian.Uint32(m.Sum(nil))
}

// location is the Location header value for a Redirect Information
// (TS 29.244 Table 8.2.20-1). For "IPv4 and IPv6 addresses" the Redirect
// Server Address is the IPv4 one and the Other Redirect Server Address
// the IPv6 one (§8.2.20); the subscriber gets the one of its own family.
// ok is false for a SIP URI, or a value unsafe in an HTTP header.
func location(ri ie.RedirectInformation, v6 bool) (string, bool) {
	var loc string
	switch ri.AddressType {
	case ie.RedirectAddressURL:
		loc = ri.Address
	case ie.RedirectAddressIPv4:
		loc = hostURL(ri.Address)
	case ie.RedirectAddressIPv6:
		loc = hostURL(ri.Address)
	case ie.RedirectAddressIPv4AndIPv6:
		if v6 {
			loc = hostURL(ri.OtherAddress)
		} else {
			loc = hostURL(ri.Address)
		}
	default:
		return "", false
	}
	if loc == "" || strings.IndexFunc(loc, func(c rune) bool { return c <= ' ' || c > '~' }) >= 0 {
		return "", false
	}
	return loc, true
}

func hostURL(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	if a.Is6() && !a.Is4In6() {
		return "http://[" + a.String() + "]/"
	}
	return "http://" + a.Unmap().String() + "/"
}

// httpRedirect is the response (RFC 9110 §15.4.3 "302 Found": "The server
// SHOULD generate a Location header field in the response containing a
// URI reference for the different URI").
func httpRedirect(loc string) []byte {
	return []byte("HTTP/1.1 302 Found\r\nLocation: " + loc +
		"\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}
