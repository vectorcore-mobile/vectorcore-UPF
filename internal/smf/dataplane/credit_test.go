package dataplane_test

import (
	"context"
	"net/netip"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/smf/dataplane"
)

// Audit C-4, against the real UPF PFCP server: an online-charged session's
// uplink leg on a Traffic Endpoint (TS 29.244 §5.2.1A.2), the quota-action
// FAR (§5.2.2.2.1), and an allow-list sharing the leg's F-TEID.

func provisionOnline(t *testing.T, p *dataplane.PFCPProvisioner, qa *dataplane.QuotaAction) dataplane.Provisioned {
	t.Helper()
	prov, err := p.Provision(context.Background(), dataplane.SessionRef{
		IMSI: "001010000000001", EBI: 5, UEIP: netip.MustParseAddr("10.45.0.2"),
		SGWUplinkFTEID: dataplane.FTEID{TEID: 0x6601, IPv4: netip.MustParseAddr("10.1.1.1")},
		Charging:       dataplane.SessionCharging{Enabled: true, InitialVolumeQuotaBytes: 1 << 20, Online: true, QuotaAction: qa},
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return prov
}

func TestPFCPProvisioner_OnlineUsesTrafficEndpoint(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	prov := provisionOnline(t, p, nil)
	if !prov.TrafficEndpoint || prov.FTEID.TEID == 0 {
		t.Fatalf("Provisioned %+v, want the uplink leg on a Traffic Endpoint", prov)
	}
	sess, _ := srv.Session(prov.SEID)
	te := sess.TrafficEndpoints[1]
	pdr := sess.PDRs[1]
	if te == nil || te.LocalTEID != prov.FTEID.TEID || pdr == nil || !pdr.HasTrafficEndpoint || pdr.LocalTEID != prov.FTEID.TEID {
		t.Fatalf("UPF Traffic Endpoint %+v, uplink PDR %+v", te, pdr)
	}
	if !p.SupportsFinalUnitActions(true) {
		t.Fatal("the UPF advertises QUOAC, PDIU and TREU")
	}
}

func TestPFCPProvisioner_QuotaActionAtEstablishment(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	ri := &ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://topup.example/"}
	prov := provisionOnline(t, p, &dataplane.QuotaAction{Redirect: ri})
	sess, _ := srv.Session(prov.SEID)
	if sess.URRs[1].QuotaActionFARID != 5 || !sess.FARs[5].HasRedirect || sess.FARs[5].DestInterface != ie.InterfaceAccess {
		t.Fatalf("URR %+v, FAR 5 %+v", sess.URRs[1], sess.FARs[5])
	}
}

func TestPFCPProvisioner_ChangeCredit(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	ctx := context.Background()
	prov := provisionOnline(t, p, nil)
	ueIP := netip.MustParseAddr("10.45.0.2")

	// A final grant with REDIRECT: quota + a new quota-action FAR.
	q := uint64(5000)
	ri := &ie.RedirectInformation{AddressType: ie.RedirectAddressURL, Address: "http://topup.example/"}
	if _, err := p.ChangeCredit(ctx, dataplane.CreditChange{SEID: prov.SEID, Quota: &q, SetQuotaAction: &dataplane.QuotaAction{Redirect: ri}}); err != nil {
		t.Fatalf("ChangeCredit (final grant): %v", err)
	}
	sess, _ := srv.Session(prov.SEID)
	if sess.URRs[1].Quota.Total != 5000 || sess.URRs[1].QuotaActionFARID != 5 || !sess.FARs[5].HasRedirect {
		t.Fatalf("after final grant: URR %+v FAR 5 %+v", sess.URRs[1], sess.FARs[5])
	}

	// The final units used: install the allow-list.
	dns := ie.SDFFilter{Protocol: 17, Remote: netip.MustParsePrefix("198.51.100.53/32"), RemotePort: 53}
	al, err := p.ChangeCredit(ctx, dataplane.CreditChange{SEID: prov.SEID, UplinkPDRID: prov.UplinkPDRID, UEIP: ueIP,
		InstallAllowList: []dataplane.AllowRule{{Uplink: true, Permit: true, Filter: dns}, {Permit: true, Filter: dns}, {Uplink: true, Filter: ie.SDFFilter{}}}})
	if err != nil {
		t.Fatalf("ChangeCredit (allow-list): %v", err)
	}
	if len(al.UplinkPDRs) != 2 || len(al.DownlinkPDRs) != 1 {
		t.Fatalf("installed %+v", al)
	}
	sess, _ = srv.Session(prov.SEID)
	ul0, ul1, dl0 := sess.PDRs[al.UplinkPDRs[0]], sess.PDRs[al.UplinkPDRs[1]], sess.PDRs[al.DownlinkPDRs[0]]
	if ul0.LocalTEID != prov.FTEID.TEID || !ul0.HasTrafficEndpoint || ul0.SDFFilter != dns || ul0.FARID != 1 || ul0.URRID != 0 || ul0.Precedence >= 100 {
		t.Fatalf("uplink permit PDR %+v: want the leg's TEID, the DNS filter, FAR 1, no URR, out-ranking PDR 1", ul0)
	}
	if ul1.FARID != 6 || sess.FARs[6] == nil || sess.FARs[6].ApplyAction != ie.ApplyActionDROP || ul1.Precedence <= ul0.Precedence {
		t.Fatalf("uplink deny PDR %+v FAR 6 %+v", ul1, sess.FARs[6])
	}
	if dl0.UEIP != ueIP || dl0.FARID != 2 || dl0.SourceInterface != ie.InterfaceCore {
		t.Fatalf("downlink permit PDR %+v", dl0)
	}

	// A new grant without Final-Unit-Indication: restriction lifted.
	q2 := uint64(9000)
	if _, err := p.ChangeCredit(ctx, dataplane.CreditChange{SEID: prov.SEID, Quota: &q2, RemoveQuotaAction: true, RemoveAllowList: &al}); err != nil {
		t.Fatalf("ChangeCredit (restore): %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	if len(sess.PDRs) != 2 || sess.FARs[5] != nil || sess.FARs[6] != nil || sess.URRs[1].QuotaActionFARID != 0 || sess.URRs[1].Quota.Total != 9000 {
		t.Fatalf("after restore: PDRs %v FARs %v URR %+v", sess.PDRs, sess.FARs, sess.URRs[1])
	}

	// Install and remove in one change is refused (the UPF creates before
	// it removes).
	if _, err := p.ChangeCredit(ctx, dataplane.CreditChange{SEID: prov.SEID, InstallAllowList: []dataplane.AllowRule{{Permit: true}}, RemoveAllowList: &al}); err == nil {
		t.Fatal("install+remove accepted")
	}
}

// TestPFCPProvisioner_HandoverWithTrafficEndpoint: the new leg gets its
// own Traffic Endpoint; removing the old leg removes its Traffic Endpoint
// and every PDR on it, allow-list included.
func TestPFCPProvisioner_HandoverWithTrafficEndpoint(t *testing.T) {
	srv, p := newPFCPProvisioner(t)
	ctx := context.Background()
	prov := provisionOnline(t, p, nil)
	al, err := p.ChangeCredit(ctx, dataplane.CreditChange{SEID: prov.SEID, UplinkPDRID: prov.UplinkPDRID, UEIP: netip.MustParseAddr("10.45.0.2"),
		InstallAllowList: []dataplane.AllowRule{{Uplink: true, Permit: true}}})
	if err != nil {
		t.Fatalf("ChangeCredit: %v", err)
	}
	leg, err := p.SwitchAccessLeg(ctx, dataplane.AccessLegSwitch{SEID: prov.SEID, FromUplinkPDRID: prov.UplinkPDRID,
		PeerUplinkFTEID: dataplane.FTEID{TEID: 0x5501, IPv4: netip.MustParseAddr("10.2.2.2")}, ChargingEnabled: true, TrafficEndpoint: true})
	if err != nil {
		t.Fatalf("SwitchAccessLeg: %v", err)
	}
	sess, _ := srv.Session(prov.SEID)
	if te := sess.TrafficEndpoints[2]; te == nil || te.LocalTEID != leg.FTEID.TEID || sess.PDRs[5].TrafficEndpointID != 2 {
		t.Fatalf("new leg: Traffic Endpoint 2 %+v, PDR 5 %+v", te, sess.PDRs[5])
	}
	// The allow-list moves to the new leg's Traffic Endpoint.
	if _, err := p.ChangeCredit(ctx, dataplane.CreditChange{SEID: prov.SEID, UplinkPDRID: leg.UplinkPDRID, UEIP: netip.MustParseAddr("10.45.0.2"),
		InstallAllowList: []dataplane.AllowRule{{Uplink: true, Permit: true}}}); err != nil {
		t.Fatalf("ChangeCredit on the new leg: %v", err)
	}
	if err := p.RemoveAccessLeg(ctx, prov.SEID, prov.UplinkPDRID, true); err != nil {
		t.Fatalf("RemoveAccessLeg: %v", err)
	}
	sess, _ = srv.Session(prov.SEID)
	if sess.TrafficEndpoints[1] != nil || sess.PDRs[1] != nil || sess.PDRs[al.UplinkPDRs[0]] != nil {
		t.Fatalf("old leg left behind: Traffic Endpoint %+v PDR 1 %+v allow-list %+v", sess.TrafficEndpoints[1], sess.PDRs[1], sess.PDRs[al.UplinkPDRs[0]])
	}
	var onNew int
	for _, pdr := range sess.PDRs {
		if pdr.HasTrafficEndpoint && pdr.TrafficEndpointID == 2 {
			onNew++
		}
	}
	if onNew != 2 {
		t.Fatalf("%d PDRs on the new Traffic Endpoint, want 2 (the leg and its allow-list rule)", onNew)
	}
}
