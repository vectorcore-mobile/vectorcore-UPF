package dataplane_test

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/transport"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/pfcpclient"
	"vectorcore-upf/internal/upf/pfcpserver"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 100}))
}

// newPFCPProvisioner runs a real UPF PFCP server (internal/upf/pfcpserver)
// on loopback and returns it with a PFCPProvisioner associated to it — the
// SMF's real PFCP requests against the UPF's real handling, no doubles.
func newPFCPProvisioner(t *testing.T) (*pfcpserver.Server, *dataplane.PFCPProvisioner) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := pfcpserver.New(netip.MustParseAddr("127.0.0.1"), 1000, discardLogger())
	upfConn, err := transport.Listen("127.0.0.1:0", 1, 3, discardLogger())
	if err != nil {
		t.Fatalf("UPF listen: %v", err)
	}
	upfConn.SetHandler(srv.Handle)
	go func() { _ = upfConn.Serve(ctx) }()
	t.Cleanup(func() { _ = upfConn.Close() })

	c, err := pfcpclient.New("127.0.0.1:0", 1, 3, netip.MustParseAddr("127.0.0.1"), upfConn.LocalAddr().String(), discardLogger())
	if err != nil {
		t.Fatalf("pfcpclient.New: %v", err)
	}
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { _ = c.Close() })
	time.Sleep(20 * time.Millisecond)
	actx, acancel := context.WithTimeout(ctx, 2*time.Second)
	defer acancel()
	if err := c.Associate(actx); err != nil {
		t.Fatalf("Associate: %v", err)
	}
	return srv, dataplane.NewPFCPProvisioner(c)
}

// TestPFCPProvisioner_AccessHandover (audit M-2): against the real UPF,
// SwitchAccessLeg adds the new leg's uplink PDR (ID 5, CHOOSE TEID, the
// shared FAR/QER/URR), points the downlink FAR at the new peer and removes
// the old access's dedicated bearer, in one modification; RemoveAccessLeg
// then removes the old uplink PDR; a second handover reuses PDR ID 1.
func TestPFCPProvisioner_AccessHandover(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	ctx := context.Background()
	ueIP := netip.MustParseAddr("10.45.0.2")
	sgwU := dataplane.FTEID{TEID: 0x6601, IPv4: netip.MustParseAddr("10.1.1.1")}
	prov, err := p.Provision(ctx, dataplane.SessionRef{
		IMSI: "001010000000001", EBI: 5, UEIP: ueIP, SGWUplinkFTEID: sgwU,
		Charging: dataplane.SessionCharging{Enabled: true, InitialVolumeQuotaBytes: 1 << 20},
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if prov.UplinkPDRID != 1 {
		t.Fatalf("UplinkPDRID = %d, want 1", prov.UplinkPDRID)
	}
	voice := dataplane.BearerRules{SEID: prov.SEID, Slot: 1, UEIP: ueIP, GBR: true,
		QoS:             dataplane.DedicatedBearerQoS{HasMBR: true, MBRUL: 64, MBRDL: 64, HasGBR: true, GBRUL: 64, GBRDL: 64},
		DownlinkFilters: []dataplane.BearerFilter{{ID: 1, Precedence: 10, SDF: ie.SDFFilter{Protocol: 17, RemotePort: 5060}}}}
	if _, err := p.ProvisionBearer(ctx, voice); err != nil {
		t.Fatalf("ProvisionBearer: %v", err)
	}

	epdgU := dataplane.FTEID{TEID: 0x5501, IPv4: netip.MustParseAddr("10.2.2.2")}
	leg, err := p.SwitchAccessLeg(ctx, dataplane.AccessLegSwitch{
		SEID: prov.SEID, FromUplinkPDRID: prov.UplinkPDRID, PeerUplinkFTEID: epdgU,
		ChargingEnabled: true, RemoveDedicatedBearers: []dataplane.BearerSlot{{Slot: 1, GBR: true, FilterIDs: []uint8{1}}},
	})
	if err != nil {
		t.Fatalf("SwitchAccessLeg: %v", err)
	}
	if leg.UplinkPDRID != 5 || leg.FTEID.TEID == 0 || leg.FTEID.TEID == prov.FTEID.TEID {
		t.Fatalf("leg = %+v, want PDR 5 with a new UPF TEID", leg)
	}
	sess, ok := srv.Session(prov.SEID)
	if !ok {
		t.Fatal("UPF session missing")
	}
	newPDR := sess.PDRs[5]
	if newPDR == nil || newPDR.LocalTEID != leg.FTEID.TEID || newPDR.FARID != 1 || len(newPDR.QERIDs) != 1 || newPDR.QERIDs[0] != 1 || newPDR.URRID != 1 || newPDR.SourceInterface != ie.InterfaceAccess {
		t.Fatalf("new uplink PDR = %+v", newPDR)
	}
	if sess.PDRs[1] == nil {
		t.Fatal("old uplink PDR removed by the switch; it must stay until RemoveAccessLeg")
	}
	for _, id := range []uint16{0x101, 0x1011} {
		if sess.PDRs[id] != nil {
			t.Fatalf("dedicated bearer PDR %#x still present after the switch", id)
		}
	}
	if sess.FARs[0x101] != nil || sess.FARs[0x201] != nil || sess.QERs[0x101] != nil {
		t.Fatal("dedicated bearer FAR/QER still present after the switch")
	}
	far := sess.FARs[2]
	if far == nil || far.ApplyAction != ie.ApplyActionFORW || !far.HasOHC || far.OHCTEID != epdgU.TEID || far.OHCIPv4 != epdgU.IPv4 {
		t.Fatalf("downlink FAR = %+v, want FORW with Outer Header Creation to %s/%#x", far, epdgU.IPv4, epdgU.TEID)
	}

	if err := p.RemoveAccessLeg(ctx, prov.SEID, prov.UplinkPDRID, prov.TrafficEndpoint); err != nil {
		t.Fatalf("RemoveAccessLeg: %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	if sess.PDRs[1] != nil || sess.PDRs[5] == nil || sess.FARs[1] == nil {
		t.Fatalf("after RemoveAccessLeg: PDR1=%v PDR5=%v FAR1=%v; want only the old uplink PDR gone", sess.PDRs[1], sess.PDRs[5], sess.FARs[1])
	}

	// Handover back: the new leg takes PDR ID 1 again.
	back, err := p.SwitchAccessLeg(ctx, dataplane.AccessLegSwitch{SEID: prov.SEID, FromUplinkPDRID: leg.UplinkPDRID, PeerUplinkFTEID: sgwU, ChargingEnabled: true})
	if err != nil || back.UplinkPDRID != 1 {
		t.Fatalf("second switch = %+v, %v; want PDR 1", back, err)
	}
}

// TestPFCPProvisioner_UpdateDownlinkPeers (audit M-1): against the real
// UPF, an SGW relocation points FAR 2 (default bearer) and FAR 0x203
// (the dedicated bearer in slot 3) at the new SGW-U in one modification, and keeps each
// FAR's Transport Level Marking (Table 7.5.4.3-1: fields not sent keep
// their values).
func TestPFCPProvisioner_UpdateDownlinkPeers(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	ctx := context.Background()
	ueIP := netip.MustParseAddr("10.45.0.3")
	oldSGW := dataplane.FTEID{TEID: 0x6601, IPv4: netip.MustParseAddr("10.1.1.1")}
	prov, err := p.Provision(ctx, dataplane.SessionRef{
		IMSI: "001010000000002", EBI: 5, UEIP: ueIP, SGWUplinkFTEID: oldSGW,
		QoS: dataplane.SessionQoS{HasDSCP: true, DSCP: 46},
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if _, err := p.ProvisionBearer(ctx, dataplane.BearerRules{SEID: prov.SEID, Slot: 3, UEIP: ueIP,
		DownlinkFilters: []dataplane.BearerFilter{{ID: 1, Precedence: 10, SDF: ie.SDFFilter{Protocol: 17, RemotePort: 5060}}}}); err != nil {
		t.Fatalf("ProvisionBearer: %v", err)
	}
	if err := p.UpdateBearerDownlinkPeer(ctx, prov.SEID, 3, oldSGW, dataplane.Marking{}); err != nil {
		t.Fatalf("UpdateBearerDownlinkPeer: %v", err)
	}

	newDefault := dataplane.FTEID{TEID: 0x7701, IPv4: netip.MustParseAddr("10.3.3.3")}
	newDedicated := dataplane.FTEID{TEID: 0x7702, IPv4: netip.MustParseAddr("10.3.3.3")}
	if err := p.UpdateDownlinkPeers(ctx, dataplane.DownlinkPeerUpdate{SEID: prov.SEID, Default: &newDefault, Dedicated: map[uint8]dataplane.FTEID{3: newDedicated}}); err != nil {
		t.Fatalf("UpdateDownlinkPeers: %v", err)
	}
	sess, ok := srv.Session(prov.SEID)
	if !ok {
		t.Fatal("UPF session missing")
	}
	for id, want := range map[uint32]dataplane.FTEID{2: newDefault, 0x203: newDedicated} {
		far := sess.FARs[id]
		if far == nil || far.ApplyAction != ie.ApplyActionFORW || !far.HasOHC || far.OHCTEID != want.TEID || far.OHCIPv4 != want.IPv4 || far.DestInterface != ie.InterfaceAccess {
			t.Fatalf("FAR %d = %+v, want FORW to %s/%#x", id, far, want.IPv4, want.TEID)
		}
	}
	if far := sess.FARs[2]; !far.HasTransportLevelMarking || far.DSCP != 46 {
		t.Fatalf("FAR 2 lost its Transport Level Marking: %+v", far)
	}

	// Default bearer only: FAR 0x203 keeps its peer.
	moved := dataplane.FTEID{TEID: 0x8801, IPv4: netip.MustParseAddr("10.4.4.4")}
	if err := p.UpdateDownlinkPeers(ctx, dataplane.DownlinkPeerUpdate{SEID: prov.SEID, Default: &moved}); err != nil {
		t.Fatalf("UpdateDownlinkPeers (default only): %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	if sess.FARs[2].OHCTEID != moved.TEID || sess.FARs[0x203].OHCTEID != newDedicated.TEID {
		t.Fatalf("FAR 2 TEID %#x, FAR 0x203 TEID %#x; want %#x and unchanged %#x", sess.FARs[2].OHCTEID, sess.FARs[0x203].OHCTEID, moved.TEID, newDedicated.TEID)
	}

	// Nothing to change: no request.
	if err := p.UpdateDownlinkPeers(ctx, dataplane.DownlinkPeerUpdate{SEID: prov.SEID}); err != nil {
		t.Fatalf("UpdateDownlinkPeers (empty): %v", err)
	}
	// An unknown session is rejected by the UPF.
	if err := p.UpdateDownlinkPeers(ctx, dataplane.DownlinkPeerUpdate{SEID: prov.SEID + 999, Default: &moved}); err == nil {
		t.Fatal("UpdateDownlinkPeers on an unknown SEID succeeded")
	}
}

// TestPFCPProvisioner_BearerLifecycle (audit M-15) against the real UPF
// PFCP server: two dedicated bearers in one session — a GBR bearer with
// two downlink filters policed by its own QER (TS 29.244 Table 7.5.2.5-1:
// "the bearer MBR, for a QER that is referenced by all the PDRs of a
// bearer") and a non-GBR one on the session's APN-AMBR QER 1 — on a
// dual-stack UE (the downlink PDRs carry both addresses); then a filter
// change with new MBR/GBR, the downlink upgrade with transport marking,
// and the exact removal of one bearer.
func TestPFCPProvisioner_BearerLifecycle(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	ctx := context.Background()
	ueIP, ueIPv6 := netip.MustParseAddr("10.45.0.9"), netip.MustParseAddr("2001:db8:45::9")
	prov, err := p.Provision(ctx, dataplane.SessionRef{IMSI: "001010000000009", EBI: 5, UEIP: ueIP, UEIPv6: ueIPv6,
		QoS: dataplane.SessionQoS{HasMBR: true, MBRUL: 2000, MBRDL: 5000}})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	rtp := ie.SDFFilter{Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.0/24"), RemotePort: 30000, RemotePortHigh: 30010, LocalPort: 40000}
	sip := ie.SDFFilter{Protocol: 17, RemotePort: 5060}
	voice := dataplane.BearerRules{SEID: prov.SEID, Slot: 1, UEIP: ueIP, UEIPv6: ueIPv6, GBR: true, NetworkInstance: "ims",
		QoS:             dataplane.DedicatedBearerQoS{HasMBR: true, MBRUL: 128, MBRDL: 128, HasGBR: true, GBRUL: 64, GBRDL: 64},
		DownlinkFilters: []dataplane.BearerFilter{{ID: 1, Precedence: 10, SDF: rtp}, {ID: 2, Precedence: 11, SDF: sip}}}
	vf, err := p.ProvisionBearer(ctx, voice)
	if err != nil {
		t.Fatalf("ProvisionBearer(voice): %v", err)
	}
	video := dataplane.BearerRules{SEID: prov.SEID, Slot: 2, UEIP: ueIP, UEIPv6: ueIPv6,
		DownlinkFilters: []dataplane.BearerFilter{{ID: 1, Precedence: 20, SDF: ie.SDFFilter{Protocol: 6, RemotePort: 443}}}}
	if _, err := p.ProvisionBearer(ctx, video); err != nil {
		t.Fatalf("ProvisionBearer(video): %v", err)
	}

	sess, _ := srv.Session(prov.SEID)
	ul := sess.PDRs[0x101]
	if ul == nil || ul.LocalTEID != vf.TEID || ul.FARID != 0x101 || len(ul.QERIDs) != 1 || ul.QERIDs[0] != 0x101 {
		t.Fatalf("voice uplink PDR = %+v (F-TEID %#x)", ul, vf.TEID)
	}
	dl := sess.PDRs[0x1011]
	if dl == nil || dl.FARID != 0x201 || dl.UEIP != ueIP || dl.UEIPv6 != ueIPv6 || !dl.HasSDFFilter || dl.SDFFilter != rtp || dl.Precedence != 10 || dl.QERIDs[0] != 0x101 {
		t.Fatalf("voice downlink PDR 0x1011 = %+v", dl)
	}
	if q := sess.QERs[0x101]; q == nil || !q.HasMBR || q.MBR.DL != 128 || !q.HasGBR || q.GBR.UL != 64 {
		t.Fatalf("voice QER = %+v", q)
	}
	if far := sess.FARs[0x201]; far == nil || far.ApplyAction != ie.ApplyActionDROP {
		t.Fatalf("voice downlink FAR = %+v, want DROP until the SGW-U F-TEID is known", far)
	}
	if v := sess.PDRs[0x1021]; v == nil || len(v.QERIDs) != 1 || v.QERIDs[0] != 1 || sess.QERs[0x102] != nil {
		t.Fatalf("non-GBR bearer downlink PDR = %+v (QER 0x102 %v), want only the APN-AMBR QER 1", v, sess.QERs[0x102])
	}

	// TFT change: filter 2 out, filter 3 in, new MBR/GBR.
	if err := p.ModifyBearer(ctx, dataplane.BearerChange{SEID: prov.SEID, Slot: 1, UEIP: ueIP, UEIPv6: ueIPv6, GBR: true,
		AddFilters:      []dataplane.BearerFilter{{ID: 3, Precedence: 12, SDF: ie.SDFFilter{Protocol: 17, RemotePort: 5062}}},
		RemoveFilterIDs: []uint8{2},
		QoS:             &dataplane.DedicatedBearerQoS{HasMBR: true, MBRUL: 256, MBRDL: 256, HasGBR: true, GBRUL: 96, GBRDL: 96}}); err != nil {
		t.Fatalf("ModifyBearer: %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	if sess.PDRs[0x1012] != nil || sess.PDRs[0x1013] == nil || sess.PDRs[0x1011] == nil {
		t.Fatal("ModifyBearer: filter PDRs not exchanged")
	}
	if q := sess.QERs[0x101]; q.MBR.UL != 256 || q.GBR.DL != 96 {
		t.Fatalf("voice QER after ModifyBearer = %+v", q)
	}

	sgwU := dataplane.FTEID{TEID: 0x6602, IPv4: netip.MustParseAddr("10.1.1.1")}
	if err := p.UpdateBearerDownlinkPeer(ctx, prov.SEID, 1, sgwU, dataplane.Marking{Set: true, DSCP: 46}); err != nil {
		t.Fatalf("UpdateBearerDownlinkPeer: %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	if far := sess.FARs[0x201]; far.ApplyAction != ie.ApplyActionFORW || far.OHCTEID != sgwU.TEID || !far.HasTransportLevelMarking || far.DSCP != 46 {
		t.Fatalf("voice downlink FAR after upgrade = %+v", far)
	}

	if err := p.ReleaseBearer(ctx, prov.SEID, dataplane.BearerSlot{Slot: 1, GBR: true, FilterIDs: []uint8{1, 3}}); err != nil {
		t.Fatalf("ReleaseBearer: %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	for _, id := range []uint16{0x101, 0x1011, 0x1013} {
		if sess.PDRs[id] != nil {
			t.Fatalf("PDR %#x left after ReleaseBearer", id)
		}
	}
	if sess.FARs[0x101] != nil || sess.FARs[0x201] != nil || sess.QERs[0x101] != nil {
		t.Fatal("voice FAR/QER left after ReleaseBearer")
	}
	if sess.PDRs[0x102] == nil || sess.PDRs[0x1021] == nil || sess.PDRs[1] == nil || sess.QERs[1] == nil {
		t.Fatal("ReleaseBearer removed rules of another bearer or of the default bearer")
	}
}
