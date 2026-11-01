package transport

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/panicguard"
)

// TestServe_RecoversHandlerPanic (audit M-9): a handler panic costs that
// one packet; the Conn keeps serving the next.
func TestServe_RecoversHandlerPanic(t *testing.T) {
	server, serverAddr := newTestConn(t)
	var calls atomic.Int32
	answer := echoHandler(42)
	server.SetHandler(func(conn *Conn, addr *net.UDPAddr, hdr message.Header, raw []byte) {
		if calls.Add(1) == 1 {
			panic("injected bug")
		}
		answer(conn, addr, hdr, raw)
	})
	client, _ := newTestConn(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	time.Sleep(20 * time.Millisecond)

	before := panicguard.Count()
	rc := uint8(1)
	raw, _ := message.MarshalEchoRequest(client.AllocSeq(), &rc)
	sendCtx, sendCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sendCancel()
	// The first transmission panics; the transport's retransmission (T3 =
	// 1 s) is answered.
	if _, err := client.Send(sendCtx, serverAddr, raw); err != nil {
		t.Fatalf("Send after a handler panic: %v", err)
	}
	if panicguard.Count() != before+1 {
		t.Fatalf("recovered panics = %d, want %d", panicguard.Count()-before, 1)
	}
}
