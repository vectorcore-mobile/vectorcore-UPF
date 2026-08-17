package transport

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/message"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 100}))
}

func newTestConn(t *testing.T) (*Conn, *net.UDPAddr) {
	t.Helper()
	c, err := Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr)
}

// echoHandler answers every inbound Echo Request with an Echo Response
// carrying the given restart counter.
func echoHandler(restartCounter uint8) Handler {
	return func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		_, ies, err := message.Parse(raw)
		if err != nil {
			return
		}
		req := message.ParseEchoRequest(hdr, ies)
		resp, err := message.MarshalEchoResponse(req, restartCounter)
		if err != nil {
			return
		}
		_ = conn.Reply(addr, resp)
	}
}

// TestServeBeforeSend_Liveness (rule C9): Send must not be able to
// receive a response unless Serve is already running the read loop that
// delivers into the pending-transaction map.
func TestServeBeforeSend_Liveness(t *testing.T) {
	server, serverAddr := newTestConn(t)
	server.SetHandler(echoHandler(1))
	client, _ := newTestConn(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Start the server's Serve loop (it must be able to answer) but do
	// NOT start the client's Serve loop yet — Send should time out
	// because nothing is reading the client's socket to deliver the
	// response into the pending map.
	go func() { _ = server.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	rc := uint8(1)
	raw, err := message.MarshalEchoRequest(client.AllocSeq(), &rc)
	if err != nil {
		t.Fatalf("MarshalEchoRequest: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer shortCancel()
	_, err = client.Send(shortCtx, serverAddr, raw)
	if err == nil {
		t.Fatal("expected Send to fail/timeout when client Serve() has not been started")
	}

	// Now start the client's Serve loop; a fresh Send with a new sequence
	// number must succeed.
	go func() { _ = client.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	raw2, err := message.MarshalEchoRequest(client.AllocSeq(), &rc)
	if err != nil {
		t.Fatalf("MarshalEchoRequest: %v", err)
	}
	okCtx, okCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer okCancel()
	resp, err := client.Send(okCtx, serverAddr, raw2)
	if err != nil {
		t.Fatalf("Send after Serve started: %v", err)
	}
	h, ies, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse response: %v", err)
	}
	if h.MessageType != message.MsgTypeEchoResponse {
		t.Fatalf("MessageType = %d, want %d", h.MessageType, message.MsgTypeEchoResponse)
	}
	er := message.ParseEchoResponse(h, ies)
	if er.Recovery == nil {
		t.Fatal("expected Recovery IE in response")
	}
}

// TestEchoRoundTrip is an end-to-end UDP round trip: client sends Echo
// Request, server (via Handler+Reply) answers with Echo Response.
func TestEchoRoundTrip(t *testing.T) {
	server, serverAddr := newTestConn(t)
	server.SetHandler(echoHandler(42))
	client, _ := newTestConn(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	rc := uint8(1)
	raw, err := message.MarshalEchoRequest(client.AllocSeq(), &rc)
	if err != nil {
		t.Fatalf("MarshalEchoRequest: %v", err)
	}
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sendCancel()
	resp, err := client.Send(sendCtx, serverAddr, raw)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	h, ies, err := message.Parse(resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	er := message.ParseEchoResponse(h, ies)
	rcv, err := er.Recovery.RecoveryValue()
	if err != nil || rcv != 42 {
		t.Fatalf("RecoveryValue = %d,%v want 42,nil", rcv, err)
	}
}

// TestInboundRetransmitDetection (rule C7): a duplicate inbound request
// (same peer, seq, msg type) must receive the cached response rather than
// re-invoking the handler.
func TestInboundRetransmitDetection(t *testing.T) {
	server, serverAddr := newTestConn(t)
	var handlerCalls atomic.Int32
	server.SetHandler(func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		handlerCalls.Add(1)
		_, ies, _ := message.Parse(raw)
		req := message.ParseEchoRequest(hdr, ies)
		resp, _ := message.MarshalEchoResponse(req, 9)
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

	rc := uint8(1)
	raw, err := message.MarshalEchoRequest(555, &rc)
	if err != nil {
		t.Fatalf("MarshalEchoRequest: %v", err)
	}

	// Send the exact same request bytes twice (a real retransmit).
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

	time.Sleep(20 * time.Millisecond) // let in-flight clear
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
		t.Fatalf("handler called %d times, want exactly 1 (retransmit must not re-invoke handler)", handlerCalls.Load())
	}
}
