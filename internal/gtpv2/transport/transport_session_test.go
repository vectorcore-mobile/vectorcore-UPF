package transport

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
)

// TestCreateSessionRoundTrip confirms Stage A Phase 2's generalization of
// isResponseType/Reply's cache-key construction (from Phase 1's
// Echo-only hardcoding to message.RequestTypeFor) actually works for a
// non-Echo message type end to end over real UDP, not just in
// message-package unit tests.
func TestCreateSessionRoundTrip(t *testing.T) {
	server, serverAddr := newTestConn(t)
	server.SetHandler(func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		_, ies, err := message.Parse(raw)
		if err != nil {
			return
		}
		req, err := message.ParseCreateSessionRequest(hdr, ies)
		if err != nil {
			return
		}
		resp, _ := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, message.CreateSessionResponseParams{})
		_ = conn.Reply(addr, resp)
	})
	client, _ := newTestConn(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, TEID: 0, SequenceNumber: client.AllocSeq()}
	sgwAddr := netip.MustParseAddr("10.0.0.1")
	raw, err := message.Marshal(h, []*ie.IE{
		ie.NewIMSI("001010000000001"),
		ie.NewRATType(6),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0x1234, sgwAddr),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	sendCtx, sendCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sendCancel()
	resp, err := client.Send(sendCtx, serverAddr, raw)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	respHdr, respIEs, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if respHdr.MessageType != message.MsgTypeCreateSessionResponse {
		t.Fatalf("response message type = %d, want %d", respHdr.MessageType, message.MsgTypeCreateSessionResponse)
	}
	if respHdr.TEID != 0x1234 {
		t.Fatalf("response header TEID = 0x%X, want 0x1234 (SGW's Sender F-TEID, rule C4)", respHdr.TEID)
	}
	cause, err := ie.FindFirst(respIEs, ie.TypeCause).CauseValue()
	if err != nil || cause != ie.CauseRequestAccepted {
		t.Fatalf("cause = %d, err=%v", cause, err)
	}
}

// TestInboundRetransmitDetection_CreateSession (rule C7, generalized from
// Phase 1's Echo-only mechanism): a duplicate Create Session Request (same
// peer/seq/type) must receive the cached response, not re-invoke the
// handler — verifying isResponseType/Reply's cache-key logic correctly
// covers the new message type, not just Echo.
func TestInboundRetransmitDetection_CreateSession(t *testing.T) {
	server, serverAddr := newTestConn(t)
	var handlerCalls atomic.Int32
	server.SetHandler(func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		handlerCalls.Add(1)
		_, ies, err := message.Parse(raw)
		if err != nil {
			return
		}
		req, err := message.ParseCreateSessionRequest(hdr, ies)
		if err != nil {
			return
		}
		resp, _ := message.MarshalCreateSessionResponse(req, ie.CauseRequestAccepted, message.CreateSessionResponseParams{})
		_ = conn.Reply(addr, resp)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	rawConn, err := net.DialUDP("udp4", nil, serverAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer rawConn.Close()

	h := message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeCreateSessionRequest, TEID: 0, SequenceNumber: 777}
	sgwAddr := netip.MustParseAddr("10.0.0.1")
	raw, err := message.Marshal(h, []*ie.IE{
		ie.NewIMSI("001010000000002"),
		ie.NewRATType(6),
		ie.NewFTEID(0, ie.IFTypeS5S8CSGW, 0x5678, sgwAddr),
		ie.NewAPN("internet"),
		ie.NewPDNType(ie.PDNTypeIPv4),
		ie.NewBearerContext(0, ie.NewEBI(5), ie.NewBearerQoS(0, 9, 0, 9, 0, 0, 0, 0)),
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	if _, err := rawConn.Write(raw); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	buf := make([]byte, 2048)
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n1, err := rawConn.Read(buf)
	if err != nil {
		t.Fatalf("read 1: %v", err)
	}
	resp1 := append([]byte(nil), buf[:n1]...)

	time.Sleep(20 * time.Millisecond)
	if _, err := rawConn.Write(raw); err != nil {
		t.Fatalf("write 2 (retransmit): %v", err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n2, err := rawConn.Read(buf)
	if err != nil {
		t.Fatalf("read 2: %v", err)
	}
	resp2 := append([]byte(nil), buf[:n2]...)

	if string(resp1) != string(resp2) {
		t.Fatalf("retransmit response differs: %x vs %x", resp1, resp2)
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("handler called %d times, want exactly 1", handlerCalls.Load())
	}
}
