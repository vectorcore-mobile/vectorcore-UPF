package gtpc_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/gtpv2/ie"
	"vectorcore-upf/internal/gtpv2/message"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/gtpc"
)

// failingProvisioner fails every Provision, so Create Session fails after
// the Charging ID is allocated.
type failingProvisioner struct{ *dataplane.StubProvisioner }

func (failingProvisioner) Provision(context.Context, dataplane.SessionRef) (dataplane.Provisioned, error) {
	return dataplane.Provisioned{}, errors.New("UPF unavailable")
}

// TestChargingID_Freed (audit M-7): a Charging ID is held for exactly the
// PDN connection's lifetime — freed by Delete Session and by a Create
// Session that fails after allocating it.
func TestChargingID_Freed(t *testing.T) {
	s := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, dataplane.NewStubProvisioner(testUPFAddr))
	for i := uint32(0); i < 3; i++ {
		cause, ies := acceptedCause(t, s.sendRecvRaw(t, buildCSReq(1+i, fmt.Sprintf("00101000000010%d", i), "internet", ie.PDNTypeIPv4, 0xA000+i, ie.IFTypeS5S8CSGW)))
		if cause != ie.CauseRequestAccepted {
			t.Fatalf("Create Session cause %d", cause)
		}
		if n := s.handler.ChargingIDsInUse(); n != 1 {
			t.Fatalf("Charging IDs in use = %d with one session, want 1", n)
		}
		raw, _ := message.Marshal(message.Header{Version: 2, HasTEID: true, MessageType: message.MsgTypeDeleteSessionRequest, TEID: smfControlTEID(t, ies), SequenceNumber: 100 + i}, nil)
		if cause, _ := acceptedCause(t, s.sendRecvRaw(t, raw)); cause != ie.CauseRequestAccepted {
			t.Fatalf("Delete Session cause %d", cause)
		}
		if n := s.handler.ChargingIDsInUse(); n != 0 {
			t.Fatalf("Charging IDs in use = %d after Delete Session, want 0", n)
		}
	}

	f := newTestServerWith(t, "10.45.0.0/28", []*gtpc.APN{{Name: "internet"}}, failingProvisioner{dataplane.NewStubProvisioner(testUPFAddr)})
	if cause, _ := acceptedCause(t, f.sendRecvRaw(t, buildCSReq(1, "001010000000200", "internet", ie.PDNTypeIPv4, 0xB000, ie.IFTypeS5S8CSGW))); cause == ie.CauseRequestAccepted {
		t.Fatal("Create Session accepted with a failing UPF")
	}
	if n := f.handler.ChargingIDsInUse(); n != 0 {
		t.Fatalf("Charging IDs in use = %d after a failed Create Session, want 0", n)
	}
}

// TestChargingID_KeptAcrossHandover: releasing the old access leg after a
// handover keeps the PDN connection's Charging ID (TS 32.251 §5.1.3).
func TestChargingID_KeptAcrossHandover(t *testing.T) {
	s := newTestServerFull(t, "10.45.0.0/28", []*gtpc.APN{{Name: "ims"}}, dataplane.NewStubProvisioner(testUPFAddr), true, false)
	sgw := newFakeOldPeer(t, false)
	lte := accept(t, s, csReq(1, "001010000000300", "ims", oldPeerIP, ie.IFTypeS5S8CSGW, ie.IFTypeS5S8USGW, 0x5050, 0x6601, 5, ie.RATTypeEUTRAN, nil))
	wifi := accept(t, s, csReq(2, "001010000000300", "ims", netip.MustParseAddr("10.1.1.1"), ie.IFTypeS2BePDGGTPC, ie.IFTypeS2BePDGGTPU, 0xE0E0, 0x5501, 5, ie.RATTypeWLAN, hiIndication))
	if sgw.next(t, 5*time.Second) == nil {
		t.Fatal("old access not released")
	}
	waitFor(t, "the old leg to be released", func() bool { return s.handler.Sessions().Len() == 1 })
	if n := s.handler.ChargingIDsInUse(); n != 1 || wifi.chargingID != lte.chargingID {
		t.Fatalf("Charging IDs in use = %d (ids %d -> %d), want the one kept", n, lte.chargingID, wifi.chargingID)
	}
}
