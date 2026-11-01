package gy

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// Audit C-4: Final-Unit-Indication, Validity-Time and the MSCC
// Result-Code (RFC 4006 §5.6, §8.16, §8.33-§8.39), and the CCR-U shapes
// of §5.6.2's graceful-termination interrogations.

// fuiCCA answers with an MSCC carrying the given content.
func fuiCCA(mscc ...*diam.AVP) func(*diam.Message) *diam.Message {
	return func(m *diam.Message) *diam.Message {
		a := successCCANoGrant(m)
		a.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: append(
			[]*diam.AVP{diam.NewAVP(avp.RatingGroup, avp.Mbit, 0, datatype.Unsigned32(ratingGroupDefault))}, mscc...)})
		return a
	}
}

func gsu(octets uint64) *diam.AVP {
	return diam.NewAVP(avp.GrantedServiceUnit, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.CCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(octets))}})
}

func fuiAVP(action FinalUnitAction, children ...*diam.AVP) *diam.AVP {
	return diam.NewAVP(avp.FinalUnitIndication, avp.Mbit, 0, &diam.GroupedAVP{AVP: append(
		[]*diam.AVP{diam.NewAVP(avp.FinalUnitAction, avp.Mbit, 0, datatype.Enumerated(action))}, children...)})
}

func redirectServer(addrType int32, addr string) *diam.AVP {
	return diam.NewAVP(avp.RedirectServer, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.RedirectAddressType, avp.Mbit, 0, datatype.Enumerated(addrType)),
		diam.NewAVP(avp.RedirectServerAddress, avp.Mbit, 0, datatype.UTF8String(addr)),
	}})
}

func TestDecodeCCA_FinalUnitIndication(t *testing.T) {
	for _, c := range []struct {
		name string
		cca  func(*diam.Message) *diam.Message
		want CCAResult
	}{
		{"final grant, TERMINATE", fuiCCA(gsu(5000), fuiAVP(FinalUnitTerminate)),
			CCAResult{ResultCode: 2001, HasGrant: true, GrantedTotalOctets: 5000, FinalUnit: &FinalUnit{Action: FinalUnitTerminate}}},
		{"final grant, REDIRECT with filters and Validity-Time", fuiCCA(gsu(5000),
			diam.NewAVP(avp.ValidityTime, avp.Mbit, 0, datatype.Unsigned32(600)),
			fuiAVP(FinalUnitRedirect,
				diam.NewAVP(avp.RestrictionFilterRule, avp.Mbit, 0, datatype.IPFilterRule("permit out 17 from 198.51.100.53 53 to assigned")),
				diam.NewAVP(avp.FilterID, avp.Mbit, 0, datatype.UTF8String("dns")),
				redirectServer(RedirectAddressURL, "http://topup.example/"))),
			CCAResult{ResultCode: 2001, HasGrant: true, GrantedTotalOctets: 5000, ValidityTime: 600 * time.Second, FinalUnit: &FinalUnit{
				Action: FinalUnitRedirect, RestrictionRules: []string{"permit out 17 from 198.51.100.53 53 to assigned"}, FilterIDs: []string{"dns"},
				HasRedirect: true, RedirectAddressType: RedirectAddressURL, RedirectAddress: "http://topup.example/"}}},
		{"no grant, RESTRICT_ACCESS at once (§8.34)", fuiCCA(diam.NewAVP(avp.ValidityTime, avp.Mbit, 0, datatype.Unsigned32(60)),
			fuiAVP(FinalUnitRestrictAccess, diam.NewAVP(avp.RestrictionFilterRule, avp.Mbit, 0, datatype.IPFilterRule("permit in ip from assigned to 203.0.113.0/24")))),
			CCAResult{ResultCode: 2001, ValidityTime: 60 * time.Second, FinalUnit: &FinalUnit{
				Action: FinalUnitRestrictAccess, RestrictionRules: []string{"permit in ip from assigned to 203.0.113.0/24"}}}},
		{"MSCC Result-Code 4012 under command 2001", fuiCCA(diam.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(4012))),
			CCAResult{ResultCode: 4012}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ocs := newFakeOCS(t, c.cca)
			defer ocs.close()
			cl := dialTestClient(t, ocs.ts.Addr)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, err := cl.SendCCRU(ctx, CCRUParams{GySessionID: "s;1;1", CCRequestNumber: 1})
			if err != nil {
				t.Fatalf("SendCCRU: %v", err)
			}
			res.GySessionID = ""
			if !reflect.DeepEqual(*res, c.want) {
				t.Fatalf("decoded %+v (FUI %+v), want %+v (FUI %+v)", *res, res.FinalUnit, c.want, c.want.FinalUnit)
			}
		})
	}
}

// TestDecodeCCA_FUIWithoutAction: §8.34 "The Final-Unit-Action AVP ...
// MUST always be present if the Final-Unit-Indication AVP is included".
func TestDecodeCCA_FUIWithoutAction(t *testing.T) {
	c := &Client{dp: dict.Default, log: discardLogger()}
	m := diam.NewMessage(gyCCCommandCode, diam.RequestFlag, gyApplicationID, 1, 1, dict.Default).Answer(diameterSuccess)
	m.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.FinalUnitIndication, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{redirectServer(2, "http://x/")}}),
	}})
	if _, err := c.decodeCCA(m, "s"); err == nil {
		t.Fatal("Final-Unit-Indication without Final-Unit-Action accepted")
	}
}

// TestSendCCRU_GracefulTerminationShapes: RFC 4006 §5.6.2 — after the
// final units are used, no rating AVP (no Requested-Service-Unit); at
// Validity-Time expiry, no Used-Service-Unit.
func TestSendCCRU_GracefulTerminationShapes(t *testing.T) {
	var mu sync.Mutex
	var seen []*diam.Message
	ocs := newFakeOCS(t, func(m *diam.Message) *diam.Message {
		mu.Lock()
		seen = append(seen, m)
		mu.Unlock()
		return successCCANoGrant(m)
	})
	defer ocs.close()
	cl := dialTestClient(t, ocs.ts.Addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, p := range []CCRUParams{
		{GySessionID: "s;1;1", CCRequestNumber: 1, UsedTotalOctets: 10, RequestedTotalOctets: 20},
		{GySessionID: "s;1;1", CCRequestNumber: 2, UsedTotalOctets: 10, NoRequested: true},
		{GySessionID: "s;1;1", CCRequestNumber: 3, RequestedTotalOctets: 20, NoUsed: true},
	} {
		if _, err := cl.SendCCRU(ctx, p); err != nil {
			t.Fatalf("SendCCRU: %v", err)
		}
	}
	has := func(m *diam.Message, code uint32) bool {
		a, err := m.FindAVP(avp.MultipleServicesCreditControl, 0)
		if err != nil {
			t.Fatalf("CCR-U without MSCC")
		}
		for _, c := range a.Data.(*diam.GroupedAVP).AVP {
			if c.Code == code {
				return true
			}
		}
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	for i, want := range [][2]bool{{true, true}, {true, false}, {false, true}} {
		if u, r := has(seen[i], avp.UsedServiceUnit), has(seen[i], avp.RequestedServiceUnit); u != want[0] || r != want[1] {
			t.Fatalf("CCR-U %d: USU %v RSU %v, want %v %v", i+1, u, r, want[0], want[1])
		}
	}
}

// FuzzDecodeFinalUnit (C20): decodeCCA's Final-Unit-Indication walk with
// varying content.
func FuzzDecodeFinalUnit(f *testing.F) {
	c := &Client{dp: dict.Default, log: discardLogger()}
	f.Add(true, uint32(1), "permit out ip from any to assigned", "dns", true, uint32(2), "http://x/", uint32(600), uint32(2001))
	f.Add(false, uint32(9), "", "", false, uint32(0), "", uint32(0), uint32(4012))
	f.Fuzz(func(t *testing.T, withAction bool, action uint32, rule, filterID string, withRedirect bool, addrType uint32, addr string, validity, mscc uint32) {
		var fu []*diam.AVP
		if withAction {
			fu = append(fu, diam.NewAVP(avp.FinalUnitAction, avp.Mbit, 0, datatype.Enumerated(int32(action))))
		}
		fu = append(fu, diam.NewAVP(avp.RestrictionFilterRule, avp.Mbit, 0, datatype.IPFilterRule(rule)),
			diam.NewAVP(avp.FilterID, avp.Mbit, 0, datatype.UTF8String(filterID)))
		if withRedirect {
			fu = append(fu, redirectServer(int32(addrType), addr))
		}
		m := diam.NewMessage(gyCCCommandCode, diam.RequestFlag, gyApplicationID, 1, 1, dict.Default).Answer(diameterSuccess)
		m.NewAVP(avp.MultipleServicesCreditControl, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.ValidityTime, avp.Mbit, 0, datatype.Unsigned32(validity)),
			diam.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(mscc)),
			diam.NewAVP(avp.FinalUnitIndication, avp.Mbit, 0, &diam.GroupedAVP{AVP: fu}),
		}})
		res, err := c.decodeCCA(m, "s")
		if err == nil && withAction && (res.FinalUnit == nil || uint32(res.FinalUnit.Action) != action) {
			t.Fatalf("Final-Unit-Action %d decoded as %+v", action, res.FinalUnit)
		}
	})
}
