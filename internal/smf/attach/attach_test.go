package attach_test

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"vectorcore-upf/internal/smf/attach"
	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/policy"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// spyProvisioner records the SessionRef it was given, so tests can assert
// on what Establish resolved without needing a live UPF (Stage F Phase 14
// — internal/smf/dataplane's own package has no dedicated test file,
// documented pre-existing gap; this package's own resolution logic is
// exactly what's under test here, not PFCPProvisioner's wire construction,
// which internal/upf/pfcpserver's wire-level tests already cover).
type spyProvisioner struct {
	lastRef dataplane.SessionRef
}

func (s *spyProvisioner) Provision(_ context.Context, sess dataplane.SessionRef) (dataplane.Provisioned, error) {
	s.lastRef = sess
	return dataplane.Provisioned{SEID: 1}, nil
}
func (s *spyProvisioner) Release(context.Context, dataplane.SessionRef, dataplane.Provisioned) {}
func (s *spyProvisioner) ProvisionBearer(context.Context, dataplane.DedicatedBearerRef) (dataplane.FTEID, error) {
	return dataplane.FTEID{}, nil
}
func (s *spyProvisioner) ReleaseBearer(context.Context, uint64) error { return nil }
func (s *spyProvisioner) UpdateBearerDownlinkPeer(context.Context, uint64, dataplane.FTEID) error {
	return nil
}
func (s *spyProvisioner) UpdateDefaultBearerQoS(context.Context, uint64, dataplane.SessionQoS) error {
	return nil
}

// TestEstablish_HeaderEnrichmentResolvedFromMSISDN (Stage F Phase 14)
// proves Establish resolves an enabled APN's header-enrichment content
// from the session's MSISDN and passes it to the Provisioner.
func TestEstablish_HeaderEnrichmentResolvedFromMSISDN(t *testing.T) {
	dp := &spyProvisioner{}
	rule := policy.Rule{HeaderEnrichment: policy.HeaderEnrichmentRule{
		Enabled: true, HeaderName: "X-WAP-Network-Client-MSISDN", SourceAttribute: policy.SourceAttributeMSISDN,
	}}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "mms", MSISDN: "15551234567",
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: rule,
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	he := dp.lastRef.HeaderEnrichment
	if !he.Enabled {
		t.Fatal("SessionRef.HeaderEnrichment.Enabled = false, want true")
	}
	if he.HeaderName != "X-WAP-Network-Client-MSISDN" || he.HeaderValue != "15551234567" {
		t.Fatalf("HeaderEnrichment = %+v, want {HeaderName:X-WAP-Network-Client-MSISDN HeaderValue:15551234567}", he)
	}
}

// TestEstablish_HeaderEnrichmentSkippedWhenNoMSISDN proves Establish does
// not attach an empty-valued Header Enrichment IE when the configured
// source attribute has no value for this session (e.g. no MSISDN in the
// Create Session Request) — sending an empty header value would be worse
// than omitting the IE entirely.
func TestEstablish_HeaderEnrichmentSkippedWhenNoMSISDN(t *testing.T) {
	dp := &spyProvisioner{}
	rule := policy.Rule{HeaderEnrichment: policy.HeaderEnrichmentRule{
		Enabled: true, HeaderName: "X-WAP-Network-Client-MSISDN", SourceAttribute: policy.SourceAttributeMSISDN,
	}}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "mms", MSISDN: "", // no MSISDN
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: rule,
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	if dp.lastRef.HeaderEnrichment.Enabled {
		t.Fatalf("HeaderEnrichment.Enabled = true with no MSISDN available, want false: %+v", dp.lastRef.HeaderEnrichment)
	}
}

// TestEstablish_HeaderEnrichmentDisabledByDefault proves an APN with no
// header-enrichment rule configured (the zero value policy.Rule{}) never
// attaches Header Enrichment content, matching every other per-APN opt-in
// in this project (default disabled).
func TestEstablish_HeaderEnrichmentDisabledByDefault(t *testing.T) {
	dp := &spyProvisioner{}
	_, err := attach.Establish(context.Background(), attach.Params{
		IMSI: "001010000000001", APNName: "internet", MSISDN: "15551234567",
		UEIP: netip.MustParseAddr("10.45.0.2"), Policy: policy.Rule{},
		Provisioner: dp, Log: discardLogger(), LogPrefix: "test",
	})
	if err != nil {
		t.Fatalf("Establish: %v", err)
	}
	if dp.lastRef.HeaderEnrichment.Enabled {
		t.Fatalf("HeaderEnrichment.Enabled = true for an APN with no header_enrichment configured, want false: %+v", dp.lastRef.HeaderEnrichment)
	}
}
