package transport

import (
	"context"
	"testing"
	"time"
)

// TestAwaitResponse_ResponseWinsOverCancel: deliverResponse posts the
// response and then cancels the transaction context, so Send can find
// both ready. It must return the response, never (nil, nil) — the race
// found during audit M-9.
func TestAwaitResponse_ResponseWinsOverCancel(t *testing.T) {
	for i := 0; i < 200; i++ {
		result := make(chan pendingResult, 1)
		tCtx, cancel := context.WithCancel(context.Background())
		result <- pendingResult{raw: []byte{1, 2, 3}}
		cancel()
		raw, done, err := awaitResponse(context.Background(), tCtx, result, time.Hour, 7)
		if !done || err != nil || len(raw) != 3 {
			t.Fatalf("iteration %d: raw=%v done=%v err=%v, want the response", i, raw, done, err)
		}
	}
}

// TestAwaitResponse_Cancelled: a cancelled caller gets its error; a
// cancelled transaction with no response never yields (nil, nil).
func TestAwaitResponse_Cancelled(t *testing.T) {
	ctx, cancelCaller := context.WithCancel(context.Background())
	cancelCaller()
	if raw, done, err := awaitResponse(ctx, ctx, make(chan pendingResult, 1), time.Hour, 7); !done || err != context.Canceled || raw != nil {
		t.Fatalf("caller cancelled: %v %v %v", raw, done, err)
	}
	tCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if raw, done, err := awaitResponse(context.Background(), tCtx, make(chan pendingResult, 1), time.Hour, 7); !done || err == nil || raw != nil {
		t.Fatalf("transaction cancelled without a response: %v %v %v", raw, done, err)
	}
	if _, done, err := awaitResponse(context.Background(), context.Background(), make(chan pendingResult, 1), time.Millisecond, 7); done || err != nil {
		t.Fatalf("interval passed: done=%v err=%v, want retransmit", done, err)
	}
}
