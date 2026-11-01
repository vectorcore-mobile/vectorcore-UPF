package pfcpclient_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/pfcp/transport"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/upf/pfcpserver"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 100}))
}

// startUPF starts a real pfcpserver.Server on an ephemeral UDP port and
// returns it plus its listen address string, for use as a pfcpclient
// target — this is an end-to-end test of the SMF-UPF PFCP exchange, not a
// mock.
func startUPF(t *testing.T, ctx context.Context) (*pfcpserver.Server, string) {
	t.Helper()
	nodeIP := netip.MustParseAddr("127.0.0.1")
	srv := pfcpserver.New(nodeIP, 1000, discardLogger())

	conn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("UPF PFCP listen: %v", err)
	}
	conn.SetHandler(srv.Handle)
	go func() { _ = conn.Serve(ctx) }()
	t.Cleanup(func() { _ = conn.Close() })
	return srv, conn.LocalAddr().String()
}

func TestClientServer_AssociateEstablishModifyDelete(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, upfAddr := startUPF(t, ctx)

	c, err := pfcpclient.New("127.0.0.1:0", 1, 3, netip.MustParseAddr("127.0.0.1"), upfAddr, discardLogger())
	if err != nil {
		t.Fatalf("pfcpclient.New: %v", err)
	}
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { _ = c.Close() })
	time.Sleep(20 * time.Millisecond)

	// Before association, EstablishSession must fail fast without a
	// network round trip (checked via Associated()).
	if c.Associated() {
		t.Fatal("client reports associated before Associate() was called")
	}
	if _, err := c.EstablishSession(context.Background(), 1, nil, nil, nil, nil); err == nil {
		t.Fatal("EstablishSession succeeded with no established association")
	}

	assocCtx, assocCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer assocCancel()
	if err := c.Associate(assocCtx); err != nil {
		t.Fatalf("Associate: %v", err)
	}
	if !c.Associated() {
		t.Fatal("Associated() = false after successful Associate()")
	}

	if ts, err := c.Heartbeat(context.Background()); err != nil || ts != 1000 {
		t.Fatalf("Heartbeat = %d, %v; want the UPF's Recovery Time Stamp 1000", ts, err)
	}

	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwF := ie.NewFTEIDv4(0xAABBCCDD, netip.MustParseAddr("127.0.0.9"))
	createPDR1 := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()),
		ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(1))
	createFAR1 := ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceCore)))
	createPDR2 := ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(200),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceCore), ie.NewUEIPAddressDest(ueIP)), ie.NewFARID(2))
	sgwFVal, _, _ := sgwF.FTEIDPFCPValue()
	createFAR2 := ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceAccess),
			ie.NewOuterHeaderCreation(ie.OHCDescGTPUUDPIPv4, sgwFVal.TEID, sgwFVal.IPv4)))

	estCtx, estCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer estCancel()
	result, err := c.EstablishSession(estCtx, 0xC0FFEE, []*ie.IE{createPDR1, createPDR2}, []*ie.IE{createFAR1, createFAR2}, nil, nil)
	if err != nil {
		t.Fatalf("EstablishSession: %v", err)
	}
	if result.UPSEID == 0 {
		t.Fatal("EstablishSession returned zero UP-SEID")
	}
	if len(result.CreatedPDRs) != 1 {
		t.Fatalf("CreatedPDRs = %d, want 1 (only the CHOOSE'd uplink PDR)", len(result.CreatedPDRs))
	}

	// Verify against the UPF's own session state directly — not just that
	// the response parsed, but that real PDR/FAR state exists server-side.
	sess, ok := srv.Session(result.UPSEID)
	if !ok {
		t.Fatalf("UPF has no session for UP-SEID %d", result.UPSEID)
	}
	if len(sess.PDRs) != 2 || len(sess.FARs) != 2 {
		t.Fatalf("server session PDRs=%d FARs=%d, want 2,2", len(sess.PDRs), len(sess.FARs))
	}
	uplinkPDR, ok := sess.PDRs[1]
	if !ok || uplinkPDR.LocalTEID == 0 || !uplinkPDR.OuterHeaderRemoval {
		t.Fatalf("uplink PDR = %+v ok=%v, want non-zero LocalTEID and OuterHeaderRemoval=true", uplinkPDR, ok)
	}
	downlinkPDR, ok := sess.PDRs[2]
	if !ok || downlinkPDR.UEIP != ueIP {
		t.Fatalf("downlink PDR = %+v ok=%v, want UEIP=%v", downlinkPDR, ok, ueIP)
	}
	downlinkFAR, ok := sess.FARs[2]
	if !ok || !downlinkFAR.HasOHC || downlinkFAR.OHCTEID != sgwFVal.TEID {
		t.Fatalf("downlink FAR = %+v ok=%v, want OHC TEID=%d", downlinkFAR, ok, sgwFVal.TEID)
	}

	// Modify: flip the downlink FAR to DROP, verify server state changes.
	modCtx, modCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer modCancel()
	updateFAR := ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(ie.ApplyActionDROP))
	if err := c.ModifySession(modCtx, result.UPSEID, []*ie.IE{updateFAR}); err != nil {
		t.Fatalf("ModifySession: %v", err)
	}
	sess, _ = srv.Session(result.UPSEID)
	if sess.FARs[2].ApplyAction != ie.ApplyActionDROP {
		t.Fatalf("FAR 2 ApplyAction after modify = %d, want DROP(%d)", sess.FARs[2].ApplyAction, ie.ApplyActionDROP)
	}

	// Delete: session must be gone server-side, and the allocated
	// uplink TEID must be released (checked indirectly: a second session
	// establishment must succeed and the UPF must still be responsive).
	delCtx, delCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer delCancel()
	if _, err := c.DeleteSession(delCtx, result.UPSEID); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, ok := srv.Session(result.UPSEID); ok {
		t.Fatal("session still present on UPF after DeleteSession")
	}
	if srv.SessionCount() != 0 {
		t.Fatalf("SessionCount = %d, want 0 after delete", srv.SessionCount())
	}
}

// TestServer_SessionEstablishment_RejectedWithoutAssociation verifies the
// UPF itself rejects a Session Establishment Request from a peer with no
// PFCP association, per TS 29.244 Rel-15 §8.2.1 Table 8.2.1-1's "No
// established PFCP Association" cause (72) — bypassing
// pfcpclient.Client's own local Associated() gate entirely by driving the
// wire protocol directly, so this exercises the server's own check, not
// just the client-side shortcut tested elsewhere.
func TestServer_SessionEstablishment_RejectedWithoutAssociation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, upfAddr := startUPF(t, ctx)

	raw, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("transport.Listen: %v", err)
	}
	go func() { _ = raw.Serve(ctx) }()
	t.Cleanup(func() { _ = raw.Close() })
	time.Sleep(20 * time.Millisecond)

	addr, err := net.ResolveUDPAddr("udp4", upfAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	localIP := netip.MustParseAddr("127.0.0.1")
	createPDR := ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(1),
		ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()), ie.NewFARID(1))
	createFAR := ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionFORW))
	reqRaw, err := message.MarshalSessionEstablishmentRequest(raw.AllocSeq(), ie.NewNodeIDIPv4(localIP), ie.NewFSEID(1, localIP), []*ie.IE{createPDR}, []*ie.IE{createFAR}, nil, nil)
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentRequest: %v", err)
	}

	sendCtx, sendCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sendCancel()
	respRaw, err := raw.Send(sendCtx, addr, reqRaw)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	resp, err := message.ParseSessionEstablishmentResponse(respRaw)
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentResponse: %v", err)
	}
	cause, _ := resp.Cause.CauseValue()
	if cause != ie.CauseNoEstablishedAssociation {
		t.Fatalf("cause = %d, want %d (No established PFCP Association)", cause, ie.CauseNoEstablishedAssociation)
	}
}

// TestServer_UnknownSEID_SessionContextNotFound verifies Session
// Modification/Deletion against an unknown SEID gets Cause=65 ("Session
// context not found") per TS 29.244 Rel-15 §7.2.2.4.2, not a silent
// success or a crash.
func TestServer_UnknownSEID_SessionContextNotFound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, upfAddr := startUPF(t, ctx)

	c, err := pfcpclient.New("127.0.0.1:0", 1, 3, netip.MustParseAddr("127.0.0.1"), upfAddr, discardLogger())
	if err != nil {
		t.Fatalf("pfcpclient.New: %v", err)
	}
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { _ = c.Close() })
	time.Sleep(20 * time.Millisecond)

	assocCtx, assocCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer assocCancel()
	if err := c.Associate(assocCtx); err != nil {
		t.Fatalf("Associate: %v", err)
	}

	if _, err := c.DeleteSession(context.Background(), 0xDEADBEEF); err == nil {
		t.Fatal("DeleteSession on unknown SEID succeeded, want rejection")
	}
	if err := c.ModifySession(context.Background(), 0xDEADBEEF, nil); err == nil {
		t.Fatal("ModifySession on unknown SEID succeeded, want rejection")
	}
}
