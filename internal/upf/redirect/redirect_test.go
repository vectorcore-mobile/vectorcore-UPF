package redirect

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
)

type fixedTargets map[uint32]Target

func (f fixedTargets) RedirectTarget(teid uint32) (Target, bool) {
	t, ok := f[teid]
	return t, ok
}

var (
	upfAddr  = netip.MustParseAddr("192.0.2.1")
	sgwAddr  = netip.MustParseAddr("192.0.2.10")
	peerAddr = netip.MustParseAddr("192.0.2.20") // downlink F-TEID address, not the uplink source
	ue4      = netip.MustParseAddr("10.45.0.2")
	web4     = netip.MustParseAddr("198.51.100.7")
	ue6      = netip.MustParseAddr("2001:db8:45::2")
	web6     = netip.MustParseAddr("2001:db8:ffff::7")
)

const (
	ulTEID = 0x1000
	dlTEID = 0xCAFE
)

func newTestResponder(ri ie.RedirectInformation) *Responder {
	return New(fixedTargets{ulTEID: {Redirect: ri, PeerTEID: dlTEID, PeerIPv4: peerAddr}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// uplink builds an uplink G-PDU from the UE (sport 40000) to dst:80.
// gtpExt adds the optional octets and one extension header (TS 29.281
// §5.2.1, PDU Session Container type 0x85, length 1 unit).
func uplink(src, dst netip.Addr, seq, ack uint32, flags uint8, payload string, gtpExt bool) []byte {
	tcp := make([]byte, 24)
	binary.BigEndian.PutUint16(tcp[0:], 40000)
	binary.BigEndian.PutUint16(tcp[2:], 80)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = 6 << 4 // one 4-octet option (NOP padding)
	tcp[13] = flags
	tcp[20], tcp[21], tcp[22], tcp[23] = 1, 1, 1, 1
	tcp = append(tcp, payload...)
	var inner []byte
	if src.Is6() {
		inner = make([]byte, 40)
		inner[0] = 0x60
		binary.BigEndian.PutUint16(inner[4:], uint16(len(tcp)))
		inner[6], inner[7] = 6, 64
		s, d := src.As16(), dst.As16()
		copy(inner[8:], s[:])
		copy(inner[24:], d[:])
	} else {
		inner = make([]byte, 20)
		inner[0] = 0x45
		binary.BigEndian.PutUint16(inner[2:], uint16(20+len(tcp)))
		inner[8], inner[9] = 64, 6
		s, d := src.As4(), dst.As4()
		copy(inner[12:], s[:])
		copy(inner[16:], d[:])
	}
	inner = append(inner, tcp...)
	g := []byte{0x30, 0xFF, 0, 0, 0, 0, 0x10, 0x00}
	if gtpExt {
		g[0] |= gtpFlagE
		g = append(g, 0, 0, 0, 0x85, 1, 0x09, 0, 0)
	}
	binary.BigEndian.PutUint16(g[2:], uint16(len(g)-8+len(inner)))
	g = append(g, inner...)
	out := make([]byte, 14+20+8)
	copy(out[0:6], []byte{2, 0, 0, 0, 0, 1})  // our MAC
	copy(out[6:12], []byte{2, 0, 0, 0, 0, 2}) // SGW-U side MAC
	binary.BigEndian.PutUint16(out[12:], 0x0800)
	ip := out[14:]
	ip[0], ip[9] = 0x45, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(g)))
	s, d := sgwAddr.As4(), upfAddr.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[20:], 2152)
	binary.BigEndian.PutUint16(ip[22:], 2152)
	binary.BigEndian.PutUint16(ip[24:], uint16(8+len(g)))
	return append(out, g...)
}

// checkFrame decodes a response frame independently of buildFrame and
// verifies every checksum (a correct one's-complement sum folds to 0).
func checkFrame(t *testing.T, raw []byte, v6 bool) (tcpHdr, payload []byte) {
	t.Helper()
	if !bytes.Equal(raw[0:6], []byte{2, 0, 0, 0, 0, 2}) || !bytes.Equal(raw[6:12], []byte{2, 0, 0, 0, 0, 1}) {
		t.Fatalf("Ethernet addresses not swapped: % x", raw[0:12])
	}
	ip := raw[14:]
	if ip[0] != 0x45 || ip[9] != 17 || checksum(0, ip[:20]) != 0 {
		t.Fatalf("outer IPv4 header % x", ip[:20])
	}
	if netip.AddrFrom4([4]byte(ip[12:16])) != upfAddr || netip.AddrFrom4([4]byte(ip[16:20])) != peerAddr {
		t.Fatalf("outer addresses %v -> %v, want %v -> %v (downlink FAR peer)", ip[12:16], ip[16:20], upfAddr, peerAddr)
	}
	if int(binary.BigEndian.Uint16(ip[2:])) != len(ip) {
		t.Fatalf("outer total length %d, frame has %d", binary.BigEndian.Uint16(ip[2:]), len(ip))
	}
	udp := ip[20:]
	if binary.BigEndian.Uint16(udp[0:]) != 2152 || binary.BigEndian.Uint16(udp[2:]) != 2152 || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) {
		t.Fatalf("UDP header % x", udp[:8])
	}
	g := udp[8:]
	if g[0] != 0x30 || g[1] != 0xFF || binary.BigEndian.Uint32(g[4:]) != dlTEID || int(binary.BigEndian.Uint16(g[2:])) != len(g)-8 {
		t.Fatalf("GTP-U header % x", g[:8])
	}
	inner := g[8:]
	var tcp []byte
	if v6 {
		if inner[0]>>4 != 6 || netip.AddrFrom16([16]byte(inner[8:24])) != web6 || netip.AddrFrom16([16]byte(inner[24:40])) != ue6 {
			t.Fatalf("inner IPv6 % x", inner[:40])
		}
		tcp = inner[40:]
		if checksum(pseudo6(web6.As16(), ue6.As16(), uint32(len(tcp))), tcp) != 0 {
			t.Fatal("TCP checksum (IPv6) wrong")
		}
	} else {
		if checksum(0, inner[:20]) != 0 || netip.AddrFrom4([4]byte(inner[12:16])) != web4 || netip.AddrFrom4([4]byte(inner[16:20])) != ue4 {
			t.Fatalf("inner IPv4 % x", inner[:20])
		}
		tcp = inner[20:]
		if checksum(pseudo4(web4.As4(), ue4.As4(), uint16(len(tcp))), tcp) != 0 {
			t.Fatal("TCP checksum (IPv4) wrong")
		}
	}
	if binary.BigEndian.Uint16(tcp[0:]) != 80 || binary.BigEndian.Uint16(tcp[2:]) != 40000 {
		t.Fatalf("TCP ports % x", tcp[:4])
	}
	doff := int(tcp[12]>>4) * 4
	return tcp[:doff], tcp[doff:]
}

func tcpFields(h []byte) (seq, ack uint32, flags uint8) {
	return binary.BigEndian.Uint32(h[4:]), binary.BigEndian.Uint32(h[8:]), h[13]
}

// TestRespond_Handshake: SYN → SYN-ACK (with MSS), request → one 302
// segment closing our side, client FIN → ACK; bare ACKs are not answered.
func TestRespond_Handshake(t *testing.T) {
	for _, c := range []struct {
		name     string
		src, dst netip.Addr
		ri       ie.RedirectInformation
		want     string
		gtpExt   bool
	}{
		{"IPv4, URL", ue4, web4, ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://topup.example/?r=1"}, "http://topup.example/?r=1", false},
		{"IPv4, GTP-U extension header", ue4, web4, ie.RedirectInformation{AddressType: ie.RedirectAddressIPv4, Address: "192.0.2.80"}, "http://192.0.2.80/", true},
		{"IPv6, IPv4 and IPv6 addresses", ue6, web6, ie.RedirectInformation{AddressType: ie.RedirectAddressIPv4AndIPv6, Address: "192.0.2.80", OtherAddress: "2001:db8::80"}, "http://[2001:db8::80]/", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newTestResponder(c.ri)
			v6 := c.src.Is6()
			out, err := r.Respond(uplink(c.src, c.dst, 1000, 0, tcpSYN, "", c.gtpExt))
			if err != nil || out == nil {
				t.Fatalf("SYN: %v", err)
			}
			h, _ := checkFrame(t, out, v6)
			isn, ack, flags := tcpFields(h)
			if flags != tcpSYN|tcpACK || ack != 1001 || len(h) != 24 || h[20] != 2 || h[21] != 4 {
				t.Fatalf("SYN-ACK flags %#x ack %d header % x", flags, ack, h)
			}

			if out, _ := r.Respond(uplink(c.src, c.dst, 1001, isn+1, tcpACK, "", c.gtpExt)); out != nil {
				t.Fatal("bare ACK answered")
			}

			req := "GET / HTTP/1.1\r\nHost: news.example\r\n\r\n"
			out, err = r.Respond(uplink(c.src, c.dst, 1001, isn+1, tcpACK|tcpPSH, req, c.gtpExt))
			if err != nil || out == nil {
				t.Fatalf("request: %v", err)
			}
			h, body := checkFrame(t, out, v6)
			seq, ack, flags := tcpFields(h)
			if seq != isn+1 || ack != 1001+uint32(len(req)) || flags != tcpACK|tcpPSH|tcpFIN {
				t.Fatalf("response seq %d ack %d flags %#x", seq, ack, flags)
			}
			if !strings.HasPrefix(string(body), "HTTP/1.1 302 Found\r\n") || !strings.Contains(string(body), "\r\nLocation: "+c.want+"\r\n") {
				t.Fatalf("response body %q", body)
			}

			fin := 1001 + uint32(len(req))
			done := isn + 1 + uint32(len(body)) + 1
			out, err = r.Respond(uplink(c.src, c.dst, fin, done, tcpACK|tcpFIN, "", c.gtpExt))
			if err != nil || out == nil {
				t.Fatalf("client FIN: %v", err)
			}
			h, _ = checkFrame(t, out, v6)
			if seq, ack, flags := tcpFields(h); seq != done || ack != fin+1 || flags != tcpACK {
				t.Fatalf("FIN answer seq %d ack %d flags %#x", seq, ack, flags)
			}
			if out, _ := r.Respond(uplink(c.src, c.dst, fin+1, done, tcpACK, "", c.gtpExt)); out != nil {
				t.Fatal("last ACK answered")
			}
		})
	}
}

// TestRespond_ResetsUnknownConnection: data on a connection opened before
// the restriction is reset (RFC 9293 §3.10.7.3: "<SEQ=SEG.ACK><CTL=RST>").
func TestRespond_ResetsUnknownConnection(t *testing.T) {
	r := newTestResponder(ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://topup.example/"})
	out, err := r.Respond(uplink(ue4, web4, 5000, 777777, tcpACK|tcpPSH, "GET /more HTTP/1.1\r\n\r\n", false))
	if err != nil || out == nil {
		t.Fatalf("Respond: %v", err)
	}
	h, body := checkFrame(t, out, false)
	if seq, _, flags := tcpFields(h); seq != 777777 || flags != tcpRST || len(body) != 0 {
		t.Fatalf("seq %d flags %#x body %q, want an RST at the segment's ACK", seq, flags, body)
	}
	if out, _ := r.Respond(uplink(ue4, web4, 5000, 0, tcpRST, "", false)); out != nil {
		t.Fatal("RST answered")
	}
}

// TestRespond_NotRedirectable: no redirect FAR for the TEID, a SIP URI,
// and a URL with a CR/LF (header injection) are not answered.
func TestRespond_NotRedirectable(t *testing.T) {
	syn := uplink(ue4, web4, 1, 0, tcpSYN, "", false)
	if _, err := New(fixedTargets{}, slog.New(slog.NewTextHandler(io.Discard, nil))).Respond(syn); err == nil {
		t.Fatal("unknown TEID answered")
	}
	for _, ri := range []ie.RedirectInformation{
		{AddressType: ie.RedirectAddressSIPURI, Address: "sip:topup@example"},
		{AddressType: ie.RedirectAddressURL, Address: "http://x/\r\nSet-Cookie: a=b"},
		{AddressType: ie.RedirectAddressIPv4, Address: "not-an-ip"},
	} {
		if out, err := newTestResponder(ri).Respond(syn); err == nil || out != nil {
			t.Fatalf("%+v answered", ri)
		}
	}
}

func FuzzParseFrame(f *testing.F) {
	f.Add(uplink(ue4, web4, 1, 0, tcpSYN, "", false))
	f.Add(uplink(ue6, web6, 1, 2, tcpACK, "GET / HTTP/1.1\r\n\r\n", false))
	f.Add(uplink(ue4, web4, 1, 2, tcpACK, "x", true))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r := newTestResponder(ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://a/"})
		_, _ = r.Respond(raw)
	})
}
