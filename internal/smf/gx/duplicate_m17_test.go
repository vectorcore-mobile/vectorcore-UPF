package gx

import (
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// TestDuplicateAnswerDiscarded (audit M-17): a second answer for a
// Hop-by-Hop Identifier whose answer is already waiting is discarded at
// once — RFC 6733 §3 "An answer message that is received with an unknown
// Hop-by-Hop Identifier MUST be discarded" — instead of blocking the
// handler (and with it go-diameter's connection teardown) forever.
func TestDuplicateAnswerDiscarded(t *testing.T) {
	c := &Client{log: discardLogger(), pending: map[uint32]chan *diam.Message{}}
	ch := make(chan *diam.Message, 1)
	c.pending[42] = ch
	answer := diam.NewMessage(272, 0, 16777238, 42, 1, dict.Default)
	c.handleCCA(nil, answer) // the answer
	done := make(chan struct{})
	go func() {
		c.handleCCA(nil, answer) // its duplicate
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("duplicate answer blocked the handler")
	}
	if got := <-ch; got != answer {
		t.Fatal("first answer not delivered")
	}
}
