package dataplane_test

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/upf/pfcpserver"
)

// m8Fixture is a real UPF PFCP server that can be made to ignore
// requests (unreachable), and a provisioner associated to it.
type m8Fixture struct {
	srv    *pfcpserver.Server
	client *pfcpclient.Client
	p      *dataplane.PFCPProvisioner
	drop   atomic.Bool
}

func newM8Fixture(t *testing.T) *m8Fixture {
	t.Helper()
	f := &m8Fixture{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f.srv = pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upfConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("UPF listen: %v", err)
	}
	upfConn.SetHandler(func(c *transport.Conn, a *net.UDPAddr, h message.Header, raw []byte) {
		if !f.drop.Load() {
			f.srv.Handle(c, a, h, raw)
		}
	})
	go func() { _ = upfConn.Serve(ctx) }()
	t.Cleanup(func() { _ = upfConn.Close() })
	f.client, err = pfcpclient.New("127.0.0.1:0", 1, 3, netip.MustParseAddr("127.0.0.1"), upfConn.LocalAddr().String(), discardLogger())
	if err != nil {
		t.Fatalf("pfcpclient.New: %v", err)
	}
	go func() { _ = f.client.Serve(ctx) }()
	t.Cleanup(func() { _ = f.client.Close() })
	time.Sleep(20 * time.Millisecond)
	f.associate(t)
	f.p = dataplane.NewPFCPProvisioner(f.client)
	return f
}

func (f *m8Fixture) associate(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := f.client.Associate(ctx); err != nil {
		t.Fatalf("Associate: %v", err)
	}
}

func (f *m8Fixture) provision(t *testing.T) dataplane.Provisioned {
	t.Helper()
	prov, err := f.p.Provision(context.Background(), dataplane.SessionRef{IMSI: "001010000000001", EBI: 5, UEIP: netip.MustParseAddr("10.45.0.2")})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return prov
}

// releaseShort releases with a short deadline, as an unanswered request
// would end.
func (f *m8Fixture) releaseShort(prov dataplane.Provisioned) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.p.Release(ctx, dataplane.SessionRef{}, prov)
}

// TestRelease_FreesCPSEIDOnConfirmation (audit M-8): a confirmed deletion
// frees the CP SEID; so does "Session context not found" (TS 29.244
// §6.3.4.3: the F-SEID "is unknown").
func TestRelease_FreesCPSEIDOnConfirmation(t *testing.T) {
	f := newM8Fixture(t)
	prov := f.provision(t)
	if f.p.CPSEIDsInUse() != 1 {
		t.Fatalf("CP SEIDs in use = %d, want 1", f.p.CPSEIDsInUse())
	}
	f.p.Release(context.Background(), dataplane.SessionRef{}, prov)
	if f.p.CPSEIDsInUse() != 0 || f.p.PendingDeletions() != 0 {
		t.Fatalf("after release: %d CP SEIDs, %d pending; want 0, 0", f.p.CPSEIDsInUse(), f.p.PendingDeletions())
	}

	prov = f.provision(t)
	if _, err := f.client.DeleteSession(context.Background(), prov.SEID); err != nil {
		t.Fatalf("out-of-band DeleteSession: %v", err)
	}
	f.p.Release(context.Background(), dataplane.SessionRef{}, prov) // cause 65
	if f.p.CPSEIDsInUse() != 0 || f.p.PendingDeletions() != 0 {
		t.Fatalf("after cause 65: %d CP SEIDs, %d pending; want 0, 0", f.p.CPSEIDsInUse(), f.p.PendingDeletions())
	}
}

// TestRelease_UnansweredDeletionRetried: an unanswered deletion keeps the
// CP SEID and is retried until the UPF confirms it.
func TestRelease_UnansweredDeletionRetried(t *testing.T) {
	f := newM8Fixture(t)
	prov := f.provision(t)
	f.drop.Store(true)
	f.releaseShort(prov)
	if f.p.PendingDeletions() != 1 || f.p.CPSEIDsInUse() != 1 {
		t.Fatalf("after an unanswered deletion: %d pending, %d CP SEIDs; want 1, 1 (CP SEID kept)", f.p.PendingDeletions(), f.p.CPSEIDsInUse())
	}
	if _, ok := f.srv.Session(prov.SEID); !ok {
		t.Fatal("UPF session gone although the deletion was never received")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	f.p.RetryPendingDeletions(ctx) // still unreachable
	cancel()
	if f.p.PendingDeletions() != 1 {
		t.Fatal("deletion dropped while the UPF is still unreachable")
	}
	f.drop.Store(false)
	f.p.RetryPendingDeletions(context.Background())
	if f.p.PendingDeletions() != 0 || f.p.CPSEIDsInUse() != 0 {
		t.Fatalf("after the retry: %d pending, %d CP SEIDs; want 0, 0", f.p.PendingDeletions(), f.p.CPSEIDsInUse())
	}
	if _, ok := f.srv.Session(prov.SEID); ok {
		t.Fatal("UPF session not deleted by the retry (orphaned)")
	}
}

// TestRelease_NewAssociationCompletesDeletion: once the association is set
// up again, the UPF has deleted the old association's sessions (TS 29.244
// Table 7.4.4.1-1 NOTE), so a pending deletion is complete without another
// request.
func TestRelease_NewAssociationCompletesDeletion(t *testing.T) {
	f := newM8Fixture(t)
	prov := f.provision(t)
	f.drop.Store(true)
	f.releaseShort(prov)
	f.drop.Store(false)
	f.associate(t)
	if _, ok := f.srv.Session(prov.SEID); ok {
		t.Fatal("UPF kept the old association's session")
	}
	// Complete from the association change alone, even with the UPF not
	// answering right now.
	f.drop.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.p.RetryPendingDeletions(ctx)
	if f.p.PendingDeletions() != 0 || f.p.CPSEIDsInUse() != 0 {
		t.Fatalf("%d pending, %d CP SEIDs; want 0, 0", f.p.PendingDeletions(), f.p.CPSEIDsInUse())
	}
}

// TestForget: the UPF lost the session (audit H-1), so the CP SEID is
// free without a request.
func TestForget(t *testing.T) {
	f := newM8Fixture(t)
	f.p.Forget(f.provision(t))
	if f.p.CPSEIDsInUse() != 0 {
		t.Fatalf("CP SEIDs in use = %d after Forget", f.p.CPSEIDsInUse())
	}
}
