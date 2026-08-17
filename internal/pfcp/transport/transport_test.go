package transport

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/message"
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

func heartbeatHandler(ts uint32) Handler {
	return func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		req, err := message.ParseHeartbeatRequest(raw)
		if err != nil {
			return
		}
		resp, err := message.MarshalHeartbeatResponse(req, ts)
		if err != nil {
			return
		}
		_ = conn.Reply(addr, resp)
	}
}

// TestServeBeforeSend_Liveness (rule C9): Send must not be able to
// receive a response unless Serve is already running.
func TestServeBeforeSend_Liveness(t *testing.T) {
	server, serverAddr := newTestConn(t)
	server.SetHandler(heartbeatHandler(100))
	client, _ := newTestConn(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() { _ = server.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	raw, err := message.MarshalHeartbeatRequest(client.AllocSeq(), 1)
	if err != nil {
		t.Fatalf("MarshalHeartbeatRequest: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer shortCancel()
	if _, err := client.Send(shortCtx, serverAddr, raw); err == nil {
		t.Fatal("expected Send to fail/timeout when client Serve() has not been started")
	}

	go func() { _ = client.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	raw2, err := message.MarshalHeartbeatRequest(client.AllocSeq(), 1)
	if err != nil {
		t.Fatalf("MarshalHeartbeatRequest: %v", err)
	}
	okCtx, okCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer okCancel()
	resp, err := client.Send(okCtx, serverAddr, raw2)
	if err != nil {
		t.Fatalf("Send after Serve started: %v", err)
	}
	if _, err := message.ParseHeartbeatResponse(resp); err != nil {
		t.Fatalf("ParseHeartbeatResponse: %v", err)
	}
}

func TestHeartbeatRoundTripOverUDP(t *testing.T) {
	server, serverAddr := newTestConn(t)
	server.SetHandler(heartbeatHandler(42))
	client, _ := newTestConn(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	raw, err := message.MarshalHeartbeatRequest(client.AllocSeq(), 1)
	if err != nil {
		t.Fatalf("MarshalHeartbeatRequest: %v", err)
	}
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sendCancel()
	resp, err := client.Send(sendCtx, serverAddr, raw)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	parsed, err := message.ParseHeartbeatResponse(resp)
	if err != nil {
		t.Fatalf("ParseHeartbeatResponse: %v", err)
	}
	ts, err := parsed.RecoveryTimeStamp.RecoveryTimeStampValue()
	if err != nil || ts != 42 {
		t.Fatalf("RecoveryTimeStampValue = %d,%v want 42,nil", ts, err)
	}
}

// TestInboundRetransmitDetection (rule C7 applied to PFCP): a duplicate
// inbound request (same peer, seq — PFCP's retransmit key has no message
// type component, unlike GTPv2-C's) must receive the cached response
// rather than re-invoking the handler.
func TestInboundRetransmitDetection(t *testing.T) {
	server, serverAddr := newTestConn(t)
	var handlerCalls atomic.Int32
	server.SetHandler(func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		handlerCalls.Add(1)
		req, _ := message.ParseHeartbeatRequest(raw)
		resp, _ := message.MarshalHeartbeatResponse(req, 9)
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

	raw, err := message.MarshalHeartbeatRequest(555, 1)
	if err != nil {
		t.Fatalf("MarshalHeartbeatRequest: %v", err)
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
		t.Fatalf("handler called %d times, want exactly 1 (retransmit must not re-invoke handler)", handlerCalls.Load())
	}
}
