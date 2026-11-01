package enrichrunner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
)

type fakeRx struct {
	frames [][]byte
	i      int
}

func (r *fakeRx) ReadFrame() ([]byte, error) {
	if r.i >= len(r.frames) {
		return nil, io.EOF
	}
	f := r.frames[r.i]
	r.i++
	return f, nil
}

type fakeTx struct{ written [][]byte }

func (t *fakeTx) WriteFrame(f []byte) error {
	cp := append([]byte(nil), f...)
	t.written = append(t.written, cp)
	return nil
}

type fakeFARs struct {
	byTEID map[uint32][2]string // teid -> [name, value]
}

func (f *fakeFARs) HeaderEnrichmentForTEID(teid uint32) (string, string, bool) {
	v, ok := f.byTEID[teid]
	if !ok {
		return "", "", false
	}
	return v[0], v[1], true
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestRunner_EnrichesConfiguredFlow proves the end-to-end call path: a
// frame whose TEID has Header Enrichment content configured gets its
// HTTP request enriched, rebuilt, and forwarded — using fake rx/tx
// sockets so this is fully exercised without any real AF_XDP/kernel
// dependency (see Runner's doc comment on the untestable I/O boundary
// being kept as small as possible).
func TestRunner_EnrichesConfiguredFlow(t *testing.T) {
	req := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\n\r\n")
	raw := buildTestFrame(t, req, 0x42, 51000, 80, 1000, 2000, 0)

	tx := &fakeTx{}
	fars := &fakeFARs{byTEID: map[uint32][2]string{0x42: {"X-WAP-Network-Client-MSISDN", "15551234567"}}}
	r := New(&fakeRx{frames: [][]byte{raw}}, tx, tx, fars, discardLogger())
	r.handleFrame(raw)

	if len(tx.written) != 1 {
		t.Fatalf("WriteFrame called %d times, want 1", len(tx.written))
	}
	g, ok := ParseFrame(tx.written[0])
	if !ok {
		t.Fatal("forwarded frame does not parse")
	}
	wantSubstr := "X-WAP-Network-Client-MSISDN: 15551234567"
	if !bytes.Contains(g.Payload(), []byte(wantSubstr)) {
		t.Fatalf("forwarded payload = %q, want it to contain %q", g.Payload(), wantSubstr)
	}
}

// TestRunner_ForwardsUnconfiguredFlowUnmodified proves the fail-open
// path: a TEID with no Header Enrichment FAR is forwarded byte-for-byte.
func TestRunner_ForwardsUnconfiguredFlowUnmodified(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	raw := buildTestFrame(t, req, 0x99, 51000, 80, 1000, 2000, 0)

	tx := &fakeTx{}
	fars := &fakeFARs{byTEID: map[uint32][2]string{}}
	r := New(&fakeRx{frames: [][]byte{raw}}, tx, tx, fars, discardLogger())
	r.handleFrame(raw)

	if len(tx.written) != 1 || !bytes.Equal(tx.written[0], raw) {
		t.Fatal("frame with no configured enrichment was not forwarded unmodified")
	}
}

// TestRunner_NonPort80ForwardedUnmodifiedEvenIfConfigured proves the
// port-80-only match scope (design settled with the user): a configured
// TEID's traffic on a different port is never touched.
func TestRunner_NonPort80ForwardedUnmodifiedEvenIfConfigured(t *testing.T) {
	raw := buildTestFrame(t, []byte("irrelevant"), 0x42, 51000, 443, 1000, 2000, 0)
	tx := &fakeTx{}
	fars := &fakeFARs{byTEID: map[uint32][2]string{0x42: {"X-Foo", "bar"}}}
	r := New(&fakeRx{frames: [][]byte{raw}}, tx, tx, fars, discardLogger())
	r.handleFrame(raw)
	if len(tx.written) != 1 || !bytes.Equal(tx.written[0], raw) {
		t.Fatal("HTTPS-port traffic on a configured TEID must never be touched — trust-boundary requirement from this phase's design")
	}
}

// TestRunner_ContinuationSegmentGetsSeqAdjusted proves the flow-delta
// mechanism: after an insertion, a later uplink segment on the same flow
// (no HTTP request framing at all — pure continuation bytes) still gets
// its sequence number shifted by the pending delta.
func TestRunner_ContinuationSegmentGetsSeqAdjusted(t *testing.T) {
	req := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\n\r\n")
	first := buildTestFrame(t, req, 0x7, 51000, 80, 1000, 2000, 0)

	tx := &fakeTx{}
	fars := &fakeFARs{byTEID: map[uint32][2]string{0x7: {"X-WAP-Network-Client-MSISDN", "15551234567"}}}
	r := New(&fakeRx{frames: [][]byte{first}}, tx, tx, fars, discardLogger())
	r.handleFrame(first)

	enrichedLen := len(tx.written[0]) // rebuilt frame length after the insertion
	_, wasParsed := ParseFrame(tx.written[0])
	if !wasParsed {
		t.Fatal("rebuilt frame must parse")
	}
	delta := enrichedLen - len(first)
	if delta <= 0 {
		t.Fatal("test setup error: inserted header should have grown the frame")
	}

	nextSeq := uint32(1000 + len(req))
	continuation := buildTestFrame(t, []byte("more body bytes"), 0x7, 51000, 80, nextSeq, 2000, 0)
	tx.written = nil
	r.handleFrame(continuation)

	g, _ := ParseFrame(tx.written[0])
	if g.SeqNum() != nextSeq+uint32(delta) {
		t.Fatalf("continuation SeqNum = %d, want %d (original %d + pending delta %d)", g.SeqNum(), nextSeq+uint32(delta), nextSeq, delta)
	}
}

// TestRunner_FINEvictsFlowState proves the flow table doesn't grow
// unboundedly — a FIN clears the pending delta for that connection.
func TestRunner_FINEvictsFlowState(t *testing.T) {
	req := []byte("GET /mms HTTP/1.1\r\nHost: mmsc.example\r\n\r\n")
	first := buildTestFrame(t, req, 0x9, 51000, 80, 1000, 2000, 0)
	tx := &fakeTx{}
	fars := &fakeFARs{byTEID: map[uint32][2]string{0x9: {"X", "y"}}}
	r := New(&fakeRx{frames: nil}, tx, tx, fars, discardLogger())
	r.handleFrame(first)

	key := FlowKey{}
	f, _ := ParseFrame(first)
	key = f.FlowKey()
	if r.flows.uplinkDelta(key) == 0 {
		t.Fatal("test setup error: expected a pending delta before FIN")
	}

	finFrame := buildTestFrame(t, nil, 0x9, 51000, 80, 1100, 2000, tcpFlagFIN)
	r.handleFrame(finFrame)
	if r.flows.uplinkDelta(key) != 0 {
		t.Fatal("flow state was not evicted after FIN")
	}
}

func TestRunner_UnparseableFrameForwardedUnmodified(t *testing.T) {
	raw := []byte{0x01, 0x02, 0x03} // far too short to parse
	tx := &fakeTx{}
	r := New(&fakeRx{frames: nil}, tx, tx, &fakeFARs{byTEID: map[uint32][2]string{}}, discardLogger())
	r.handleFrame(raw)
	if len(tx.written) != 1 || !bytes.Equal(tx.written[0], raw) {
		t.Fatal("unparseable frame must be forwarded unmodified (fail open), never dropped")
	}
}

func TestRunner_Run_StopsOnRxError(t *testing.T) {
	r := New(&fakeRx{frames: nil}, &fakeTx{}, &fakeTx{}, &fakeFARs{byTEID: map[uint32][2]string{}}, discardLogger())
	err := r.Run(context.Background())
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Run() error = %v, want io.EOF", err)
	}
}
