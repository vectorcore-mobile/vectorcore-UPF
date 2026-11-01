package pfcpserver

import (
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
)

// Audit C-4: PDI optimization (Traffic Endpoints, TS 29.244 §5.2.1A.2),
// Redirect Information (§5.4.7) and FAR ID for Quota Action (§5.2.2.2.1)
// on the UP function side.

func teUplinkPDR(id uint16, prec uint32, te uint8, farID uint32, extra ...*ie.IE) *ie.IE {
	pdi := []*ie.IE{ie.NewSourceInterface(ie.InterfaceAccess), ie.NewTrafficEndpointID(te)}
	children := []*ie.IE{ie.NewPDRID(id), ie.NewPrecedence(prec), ie.NewOuterHeaderRemoval(ie.OHRDescGTPUUDPIPv4), ie.NewFARID(farID)}
	var pdiExtra, rest []*ie.IE
	for _, e := range extra {
		if e.Type == ie.TypeSDFFilter {
			pdiExtra = append(pdiExtra, e)
		} else {
			rest = append(rest, e)
		}
	}
	children = append(children, ie.NewPDI(append(pdi, pdiExtra...)...))
	return ie.NewCreatePDR(append(children, rest...)...)
}

// establishTE establishes a session whose uplink PDR 1 uses Traffic
// Endpoint 1 (CHOOSE) and URR 1 (quota q, FAR 5 as quota action when
// qa is set), and returns the UP-SEID and the Traffic Endpoint's TEID.
func establishTE(t *testing.T, h *testHarness, q uint64, qa *ie.IE) (uint64, uint32) {
	t.Helper()
	te := ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(1), ie.NewFTEIDChoose())
	urrChildren := []*ie.IE{ie.NewURRID(1), ie.NewMeasurementMethodVolume(), ie.NewReportingTriggersVolume(),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: q}), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: q})}
	fars := []*ie.IE{uplinkFAR()}
	if qa != nil {
		urrChildren = append(urrChildren, ie.NewFARID(5))
		fars = append(fars, qa)
	}
	raw, err := message.MarshalSessionEstablishmentRequest(h.client.AllocSeq(), ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1")),
		ie.NewFSEID(1, netip.MustParseAddr("127.0.0.1")), []*ie.IE{teUplinkPDR(1, 100, 1, 1, ie.NewURRID(1))}, fars, nil,
		[]*ie.IE{ie.NewCreateURR(urrChildren...)}, te)
	if err != nil {
		t.Fatalf("MarshalSessionEstablishmentRequest: %v", err)
	}
	resp, err := message.ParseSessionEstablishmentResponse(h.sendRaw(t, raw))
	if err != nil {
		t.Fatalf("ParseSessionEstablishmentResponse: %v", err)
	}
	if c, _ := resp.Cause.CauseValue(); c != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", c)
	}
	if len(resp.CreatedPDRs) != 0 || len(resp.CreatedTrafficEndpoints) != 1 {
		t.Fatalf("Created PDRs %d, Created Traffic Endpoints %d; want 0 and 1 (the F-TEID belongs to the Traffic Endpoint)", len(resp.CreatedPDRs), len(resp.CreatedTrafficEndpoints))
	}
	children, _ := resp.CreatedTrafficEndpoints[0].Children()
	if id, _ := ie.Find(children, ie.TypeTrafficEndpointID).TrafficEndpointIDValue(); id != 1 {
		t.Fatalf("Created Traffic Endpoint ID %d", id)
	}
	f, _, err := ie.Find(children, ie.TypeFTEID).FTEIDPFCPValue()
	if err != nil {
		t.Fatalf("Created Traffic Endpoint F-TEID: %v", err)
	}
	up, _ := resp.UPFSEID.FSEIDValue()
	return up.SEID, f.TEID
}

func redirectQAFAR() *ie.IE {
	return ie.NewCreateFAR(ie.NewFARID(5), ie.NewApplyAction(ie.ApplyActionFORW),
		ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceAccess),
			ie.NewRedirectInformation(ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://portal.example/"})))
}

// TestTrafficEndpoint_SharedTEID: PDRs created later on the same Traffic
// Endpoint share its F-TEID; removing one of them keeps the TEID;
// removing the Traffic Endpoint deletes the PDRs referring to it and
// frees the TEID (§5.2.1A.2, §5.5.3, Table 7.5.4.1-1).
func TestTrafficEndpoint_SharedTEID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	upSEID, teid := establishTE(t, h, 1000, nil)
	if !h.srv.HasLocalTEID(teid) {
		t.Fatal("Traffic Endpoint TEID not allocated")
	}
	allow := teUplinkPDR(32, 1, 1, 1, ie.NewSDFFilter(ie.SDFFilter{Protocol: 17, RemotePort: 53}))
	if c, _ := modify(t, h, upSEID, message.SessionModificationRequestParams{CreatePDRs: []*ie.IE{allow}}).Cause.CauseValue(); c != ie.CauseRequestAccepted {
		t.Fatalf("Create PDR on the Traffic Endpoint: cause %d", c)
	}
	sess, _ := h.srv.Session(upSEID)
	if p := sess.PDRs[32]; p == nil || p.LocalTEID != teid || !p.HasTrafficEndpoint || !p.HasSDFFilter {
		t.Fatalf("PDR 32 = %+v, want the Traffic Endpoint's TEID %#x", p, teid)
	}

	modify(t, h, upSEID, message.SessionModificationRequestParams{RemovePDRs: []*ie.IE{ie.NewRemovePDR(ie.NewPDRID(32))}})
	if !h.srv.HasLocalTEID(teid) {
		t.Fatal("removing a PDR freed its Traffic Endpoint's TEID")
	}

	resp := modify(t, h, upSEID, message.SessionModificationRequestParams{RemoveTrafficEndpoints: []*ie.IE{ie.NewRemoveTrafficEndpoint(ie.NewTrafficEndpointID(1))}})
	if c, _ := resp.Cause.CauseValue(); c != ie.CauseRequestAccepted {
		t.Fatalf("Remove Traffic Endpoint cause %d", c)
	}
	sess, _ = h.srv.Session(upSEID)
	if len(sess.PDRs) != 0 || len(sess.TrafficEndpoints) != 0 {
		t.Fatalf("after Remove Traffic Endpoint: PDRs %v, Traffic Endpoints %v; want both empty", sess.PDRs, sess.TrafficEndpoints)
	}
	if h.srv.HasLocalTEID(teid) {
		t.Fatal("Traffic Endpoint TEID still allocated after its removal")
	}
}

// TestTrafficEndpoint_Rejections: Table 7.5.2.2-2 ("shall not be present
// if Traffic Endpoint ID is present"), an unknown Traffic Endpoint, and a
// Local F-TEID without CHOOSE (§5.5.3).
func TestTrafficEndpoint_Rejections(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	upSEID, _ := establishTE(t, h, 1000, nil)
	for name, p := range map[string]message.SessionModificationRequestParams{
		"F-TEID with Traffic Endpoint ID": {CreatePDRs: []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(9), ie.NewPrecedence(1),
			ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewTrafficEndpointID(1), ie.NewFTEIDChoose()), ie.NewFARID(1))}},
		"unknown Traffic Endpoint":      {CreatePDRs: []*ie.IE{teUplinkPDR(9, 1, 7, 1)}},
		"explicit Local F-TEID":         {CreateTrafficEndpoints: []*ie.IE{ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(2), ie.NewFTEIDv4(0x1234, netip.MustParseAddr("127.0.0.1")))}},
		"duplicate Traffic Endpoint ID": {CreateTrafficEndpoints: []*ie.IE{ie.NewCreateTrafficEndpoint(ie.NewTrafficEndpointID(1), ie.NewFTEIDChoose())}},
	} {
		if c, _ := modify(t, h, upSEID, p).Cause.CauseValue(); c == ie.CauseRequestAccepted {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// TestQuotaAction_StoredAndValidated: FAR ID for Quota Action in Create
// URR and Update URR (Tables 7.5.2.4-1, 7.5.4.4), the Redirect Information
// it carries (Table 7.5.2.3-2), a reference to a FAR that does not exist,
// and a removed FAR no longer being the quota action.
func TestQuotaAction_StoredAndValidated(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	upSEID, _ := establishTE(t, h, 1000, redirectQAFAR())
	sess, _ := h.srv.Session(upSEID)
	if sess.URRs[1].QuotaActionFARID != 5 {
		t.Fatalf("QuotaActionFARID = %d, want 5", sess.URRs[1].QuotaActionFARID)
	}
	if far := sess.FARs[5]; !far.HasRedirect || far.Redirect.AddressType != ie.RedirectAddressURL || far.Redirect.Address != "http://portal.example/" {
		t.Fatalf("FAR 5 redirect = %+v", far)
	}

	bad := ie.NewUpdateURR(ie.NewURRID(1), ie.NewFARID(99))
	if c, _ := modify(t, h, upSEID, message.SessionModificationRequestParams{UpdateURRs: []*ie.IE{bad}}).Cause.CauseValue(); c == ie.CauseRequestAccepted {
		t.Fatal("FAR ID for Quota Action naming no FAR accepted")
	}

	// Change the redirect target with Update FAR (Table 7.5.4.3-2).
	upd := ie.NewUpdateFAR(ie.NewFARID(5), ie.NewUpdateForwardingParameters(
		ie.NewRedirectInformation(ie.RedirectInformation{AddressType: ie.RedirectAddressIPv4, Address: "192.0.2.80"})))
	modify(t, h, upSEID, message.SessionModificationRequestParams{UpdateFARs: []*ie.IE{upd}})
	sess, _ = h.srv.Session(upSEID)
	if sess.FARs[5].Redirect.Address != "192.0.2.80" {
		t.Fatalf("Update FAR redirect = %+v", sess.FARs[5].Redirect)
	}

	modify(t, h, upSEID, message.SessionModificationRequestParams{RemoveFARs: []*ie.IE{ie.NewRemoveFAR(ie.NewFARID(5))}})
	sess, _ = h.srv.Session(upSEID)
	if sess.URRs[1].QuotaActionFARID != 0 {
		t.Fatal("removed FAR still the quota action")
	}

	// Create URR: FAR ID for Quota Action without a Volume Quota.
	noQuota := ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethodVolume(), ie.NewReportingTriggersVolume(), ie.NewFARID(1))
	if _, err := buildURRFromCreateURR(noQuota); err == nil {
		t.Fatal("FAR ID for Quota Action without a Volume Quota accepted")
	}
}

// TestUpdateURR_ZeroQuotaReports: §5.2.2.3.1 — "At receiving a new quota
// with value set to zero, the UP function shall: - apply the FAR
// identified in the FAR ID for Quota Action IE ... and - report in a
// usage report the network resources usage measurement since the last
// usage report for that URR."
func TestUpdateURR_ZeroQuotaReports(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	cp := &fakeCP{}
	h.client.SetHandler(cp.Handle)
	upfConnFor(t, h)
	upSEID, _ := establishTE(t, h, 1000, redirectQAFAR())
	stats := newFakeStats()
	h.srv.SetStatsReader(stats, testCounterID)
	stats.set(testCounterID(upSEID, 1), 70)

	upd := ie.NewUpdateURR(ie.NewURRID(1), ie.NewVolumeThreshold(ie.Volume{HasTotal: true, Total: 0}), ie.NewVolumeQuota(ie.Volume{HasTotal: true, Total: 0}))
	if c, _ := modify(t, h, upSEID, message.SessionModificationRequestParams{UpdateURRs: []*ie.IE{upd}}).Cause.CauseValue(); c != ie.CauseRequestAccepted {
		t.Fatalf("Update URR cause %d", c)
	}
	sess, _ := h.srv.Session(upSEID)
	if !sess.URRs[1].QuotaExhausted {
		t.Fatal("zero quota did not take effect at once")
	}
	deadline := time.Now().Add(2 * time.Second)
	for cp.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cp.count() != 1 {
		t.Fatalf("usage reports = %d, want 1", cp.count())
	}
	r := decodeReport(t, cp.received[0].UsageReports[0])
	if !r.trigger.VolumeQuota || r.vol.Total != 70 {
		t.Fatalf("report %+v, want VOLQU and the 70 bytes since the last report", r)
	}
}

// TestAssociationSetup_AdvertisesC4Features: TREU, PDIU and QUOAC
// (Table 8.2.25-1) are advertised, so the CP function may use them.
func TestAssociationSetup_AdvertisesC4Features(t *testing.T) {
	h := newHarness(t)
	raw, _ := message.MarshalAssociationSetupRequest(h.client.AllocSeq(), ie.NewNodeIDIPv4(netip.MustParseAddr("127.0.0.1")), 999)
	resp, err := message.ParseAssociationSetupResponse(h.sendRaw(t, raw))
	if err != nil {
		t.Fatalf("ParseAssociationSetupResponse: %v", err)
	}
	f, err := resp.UPFunctionFeatures.UPFunctionFeaturesValue()
	want := ie.UPFunctionFeaturesTREU | ie.UPFunctionFeaturesPDIU | ie.UPFunctionFeaturesQUOAC
	if err != nil || f&want != want {
		t.Fatalf("UP Function Features %#04x, want TREU, PDIU and QUOAC", f)
	}
}

// TestRedirectTarget: the redirect is the uplink rule's effective FAR —
// its own until the URR's quota is exhausted, then the FAR ID for Quota
// Action (§5.2.2.2.1) — and responses go to the downlink FAR's Outer
// Header Creation peer.
func TestRedirectTarget(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	upSEID, teid := establishTE(t, h, 1000, redirectQAFAR())
	modify(t, h, upSEID, message.SessionModificationRequestParams{
		CreatePDRs: []*ie.IE{downlinkPDR(netip.MustParseAddr("10.45.0.2"))},
		CreateFARs: []*ie.IE{downlinkFARWithOHC(0xCAFE, netip.MustParseAddr("192.0.2.20"))},
	})
	if _, ok := h.srv.RedirectTarget(teid); ok {
		t.Fatal("redirect target before the quota is exhausted")
	}
	h.srv.mu.Lock()
	h.srv.sessions[upSEID].URRs[1].QuotaExhausted = true
	h.srv.mu.Unlock()
	got, ok := h.srv.RedirectTarget(teid)
	if !ok || got.Redirect.Address != "http://portal.example/" || got.PeerTEID != 0xCAFE || got.PeerIPv4 != netip.MustParseAddr("192.0.2.20") {
		t.Fatalf("RedirectTarget = %+v, %v", got, ok)
	}
	if _, ok := h.srv.RedirectTarget(teid + 1); ok {
		t.Fatal("redirect target for an unknown TEID")
	}
}

// TestCreateURR_ZeroQuotaAppliesAtOnce: §5.2.2.3.1 "At receiving a new
// quota with value set to zero, the UP function shall: - apply the FAR
// identified in the FAR ID for Quota Action IE ..." — at establishment too
// (an OCS answer with no granted units, RFC 4006 §8.34).
func TestCreateURR_ZeroQuotaAppliesAtOnce(t *testing.T) {
	zero := ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethodVolume(), ie.NewReportingTriggersVolume(),
		ie.NewVolumeThreshold(ie.Volume{HasTotal: true}), ie.NewVolumeQuota(ie.Volume{HasTotal: true}), ie.NewFARID(5))
	u, err := buildURRFromCreateURR(zero)
	if err != nil || !u.QuotaExhausted || u.QuotaActionFARID != 5 {
		t.Fatalf("URR %+v, %v: want exhausted with quota action FAR 5", u, err)
	}
}

// TestPollURRs_ExhaustedURRNotReported: once the quota is exhausted the
// URR's measurement stops (§5.2.2.2.1 NOTE 7) — a zero threshold under a
// zero quota must not report on every poll.
func TestPollURRs_ExhaustedURRNotReported(t *testing.T) {
	f := newURRFixture(t, &URR{
		HasThreshold: true, Threshold: ie.Volume{HasTotal: true},
		HasQuota: true, Quota: ie.Volume{HasTotal: true}, QuotaExhausted: true,
	})
	f.setUsage(0, 0)
	f.poll(t)
	f.poll(t)
	if f.cp.count() != 0 {
		t.Fatalf("Session Report Requests = %d, want none from an exhausted URR", f.cp.count())
	}
}
