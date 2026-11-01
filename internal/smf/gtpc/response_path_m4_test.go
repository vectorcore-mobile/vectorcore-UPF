package gtpc_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2866"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
	smfradius "vectorcore-upf/internal/smf/radius"
)

// Audit M-4: the GTP response does not wait for requests whose answers it
// does not depend on.

// slowReleaseProvisioner's PFCP deletion takes a second.
type slowReleaseProvisioner struct{ *dataplane.StubProvisioner }

func (p slowReleaseProvisioner) Release(ctx context.Context, ref dataplane.SessionRef, prov dataplane.Provisioned) dataplane.Usage {
	time.Sleep(time.Second)
	return p.StubProvisioner.Release(ctx, ref, prov)
}

func timedSend(t *testing.T, s *testServer, raw []byte) ([]byte, time.Duration) {
	t.Helper()
	start := time.Now()
	resp := s.sendRecvRaw(t, raw)
	return resp, time.Since(start)
}

// TestDeleteSession_AnsweredBeforeRelease: TS 23.401 §5.3.8.2.1 — the
// Delete Session Response (step 7) comes before the PCRF termination (step
// 8); here the slow UPF deletion runs after it too. The address is free at
// once, so a re-attach on a one-address pool succeeds immediately.
func TestDeleteSession_AnsweredBeforeRelease(t *testing.T) {
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerWith(t, "10.45.0.0/30", []*gtpc.APN{{Name: "internet"}}, slowReleaseProvisioner{stub})
	cause, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(1, "001010000000950", "internet", ie.PDNTypeIPv4, 0xD001, ie.IFTypeS5S8CSGW)))
	if cause != ie.CauseRequestAccepted {
		t.Fatalf("Create Session cause %d", cause)
	}
	raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: smfControlTEID(t, ies), SequenceNumber: 2}, nil)
	resp, d := timedSend(t, s, raw)
	if c, _ := acceptedCause(t, resp); c != ie.CauseRequestAccepted || d > 500*time.Millisecond {
		t.Fatalf("Delete Session cause %d after %s, want accepted at once", c, d)
	}
	if c, _ := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(3, "001010000000951", "internet", ie.PDNTypeIPv4, 0xD002, ie.IFTypeS5S8CSGW))); c != ie.CauseRequestAccepted {
		t.Fatalf("attach right after the detach: cause %d, want the freed address", c)
	}
	waitFor(t, "the PFCP release", func() bool { return stub.Releases() == 1 })
}

// TestReattach_EvictionDoesNotDelay: a re-attach's eviction of the old
// session (rule C8) does not hold up the new Create Session Response.
func TestReattach_EvictionDoesNotDelay(t *testing.T) {
	stub := dataplane.NewStubProvisioner(testUPFAddr)
	s := newTestServerWith(t, "10.45.0.0/30", []*gtpc.APN{{Name: "internet"}}, slowReleaseProvisioner{stub})
	if c, _ := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(1, "001010000000952", "internet", ie.PDNTypeIPv4, 0xD003, ie.IFTypeS5S8CSGW))); c != ie.CauseRequestAccepted {
		t.Fatalf("attach cause %d", c)
	}
	resp, d := timedSend(t, s, buildCSReq(2, "001010000000952", "internet", ie.PDNTypeIPv4, 0xD004, ie.IFTypeS5S8CSGW))
	if c, _ := acceptedCause(t, resp); c != ie.CauseRequestAccepted || d > 500*time.Millisecond {
		t.Fatalf("re-attach cause %d after %s", c, d)
	}
	waitFor(t, "the old session's PFCP release", func() bool { return stub.Releases() == 1 })
}

// slowRadius is an accounting server that answers Start after 800 ms and
// records the order of what it receives.
type slowRadius struct {
	conn  net.PacketConn
	mu    sync.Mutex
	order []rfc2866.AcctStatusType
}

func newSlowRadius(t *testing.T) *slowRadius {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	r := &slowRadius{conn: c}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt, err := radius.Parse(append([]byte(nil), buf[:n]...), []byte("secret"))
			if err != nil {
				continue
			}
			typ := rfc2866.AcctStatusType_Get(pkt)
			go func() {
				if typ == rfc2866.AcctStatusType_Value_Start {
					time.Sleep(800 * time.Millisecond)
				}
				r.mu.Lock()
				r.order = append(r.order, typ)
				r.mu.Unlock()
				out, _ := pkt.Response(radius.CodeAccountingResponse).Encode()
				_, _ = c.WriteTo(out, from)
			}()
		}
	}()
	return r
}

func (r *slowRadius) seen() []rfc2866.AcctStatusType {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]rfc2866.AcctStatusType(nil), r.order...)
}

// TestRadiusStart_AfterResponseAndBeforeStop: TS 29.061 §16.3.1 — waiting
// for the Accounting Response before the GTP response is optional ("may
// wait"); a slow accounting server no longer delays the attach, and a
// detach right after still sends Stop after Start.
func TestRadiusStart_AfterResponseAndBeforeStop(t *testing.T) {
	r := newSlowRadius(t)
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet", ChargingRadiusEnabled: true}}, dataplane.NewStubProvisioner(testUPFAddr))
	rc, err := smfradius.New(smfradius.Config{ServerAddr: r.conn.LocalAddr().String(), Secret: "secret", TimeoutSeconds: 3})
	if err != nil {
		t.Fatal(err)
	}
	s.handler.SetRadiusClient(rc)

	resp, d := timedSend(t, s, buildCSReq(1, "001010000000953", "internet", ie.PDNTypeIPv4, 0xD005, ie.IFTypeS5S8CSGW))
	cause, ies := acceptedCause(t, resp)
	if cause != ie.CauseRequestAccepted || d > 400*time.Millisecond {
		t.Fatalf("Create Session cause %d after %s, want accepted before Accounting-Start is answered", cause, d)
	}
	raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: smfControlTEID(t, ies), SequenceNumber: 2}, nil)
	if c, _ := acceptedCause(t, s.sendRecvRaw(t, raw)); c != ie.CauseRequestAccepted {
		t.Fatalf("Delete Session cause %d", c)
	}
	waitFor(t, "Accounting-Start and -Stop", func() bool { return len(r.seen()) == 2 })
	if got := r.seen(); got[0] != rfc2866.AcctStatusType_Value_Start || got[1] != rfc2866.AcctStatusType_Value_Stop {
		t.Fatalf("accounting order %v, want Start then Stop", got)
	}
}

// TestAttachRollback_DoesNotDelayReject: a failed attach's CCR-T roll-back
// runs after the reject.
func TestAttachRollback_DoesNotDelayReject(t *testing.T) {
	ocs := newScriptedOCS(t, fuiAnswer{result: 2001, action: -1}) // no grant → reject + CCR-T
	ocs.terminateDelay = time.Second
	start := time.Now()
	_, cause, _ := newFUIFixture(t, ocs, "reject", false, nil)
	if cause != ie.CauseRequestRejected {
		t.Fatalf("cause %d", cause)
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Fatalf("reject after %s: it waited for the CCR-T", d)
	}
	waitFor(t, "the CCR-T", func() bool { r := ocs.requests(); return len(r) == 2 && r[1].reqType == ccrTerminate })
}
