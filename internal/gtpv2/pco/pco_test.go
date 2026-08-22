package pco

import (
	"bytes"
	"testing"
)

// TestParse_RequestGoldenVector is a hand-derived wire vector per TS
// 24.008 Figure 10.5.136 / §10.5.6.3.1 (MS-to-network direction), NOT
// produced by this package's own Marshal: a UE requesting DNS Server IPv4
// Address (0x000D) and IPv4 Link MTU (0x0010), both empty-content request
// entries, ConfigProtocol=0 (PPP, unused this phase).
//
//	octet3          = 0x00                      (config protocol = PPP)
//	entry1: 00 0D 00                             (id=0x000D, len=0)
//	entry2: 00 10 00                             (id=0x0010, len=0)
func TestParse_RequestGoldenVector(t *testing.T) {
	raw := []byte{0x00, 0x00, 0x0D, 0x00, 0x00, 0x10, 0x00}
	c, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.ConfigProtocol != ConfigProtocolPPP {
		t.Errorf("ConfigProtocol = %d, want %d", c.ConfigProtocol, ConfigProtocolPPP)
	}
	if len(c.Entries) != 2 {
		t.Fatalf("Entries = %d, want 2", len(c.Entries))
	}
	if c.Entries[0].ID != IDDNSServerIPv4Request || len(c.Entries[0].Contents) != 0 {
		t.Errorf("Entries[0] = %+v, want ID=0x000D len=0", c.Entries[0])
	}
	if c.Entries[1].ID != IDIPv4LinkMTURequest || len(c.Entries[1].Contents) != 0 {
		t.Errorf("Entries[1] = %+v, want ID=0x0010 len=0", c.Entries[1])
	}
	if !c.Has(IDDNSServerIPv4Request) {
		t.Error("Has(IDDNSServerIPv4Request) = false, want true")
	}
	if c.Has(IDIPAddressAllocViaNAS) {
		t.Error("Has(IDIPAddressAllocViaNAS) = true, want false (not present in this vector)")
	}
}

// TestMarshal_ResponseGoldenVector: hand-derived expected bytes per TS
// 24.008 for the network-to-MS direction: DNS Server IPv4 Address =
// 8.8.8.8 and IPv4 Link MTU = 1400 (0x0578), compared against raw bytes
// computed by hand from the spec figure, not merely round-tripped through
// Parse.
//
//	octet3          = 0x00
//	entry1: 00 0D 04 08 08 08 08                 (id=0x000D, len=4, 8.8.8.8)
//	entry2: 00 10 02 05 78                       (id=0x0010, len=2, MTU=1400)
func TestMarshal_ResponseGoldenVector(t *testing.T) {
	c := &Container{
		ConfigProtocol: ConfigProtocolPPP,
		Entries: []Entry{
			NewDNSServerIPv4([4]byte{8, 8, 8, 8}),
			NewIPv4LinkMTU(1400),
		},
	}
	got := c.Marshal()
	want := []byte{
		0x00,
		0x00, 0x0D, 0x04, 0x08, 0x08, 0x08, 0x08,
		0x00, 0x10, 0x02, 0x05, 0x78,
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	// And it must parse back to the same structure (round-trip, in
	// addition to the independent byte comparison above).
	back, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse(Marshal()): %v", err)
	}
	if len(back.Entries) != 2 || back.Entries[1].Contents[0] != 0x05 || back.Entries[1].Contents[1] != 0x78 {
		t.Errorf("round-trip mismatch: %+v", back)
	}
}

// TestParse_EmptyContainer covers the "octet 3 only, no entries" state —
// a valid minimum-length container (this phase's minimum: 1 octet, since
// the NAS IEI+Length octets are excluded by the GTPv2-C PCO IE framing,
// see package doc).
func TestParse_EmptyContainer(t *testing.T) {
	c, err := Parse([]byte{0x00})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Entries) != 0 {
		t.Errorf("Entries = %d, want 0", len(c.Entries))
	}
}

// TestParse_ConfigProtocolMasksSpareBits: only bits 3-1 of octet 3 are the
// configuration protocol per Table 10.5.154; bits 8-4 are spare. A sender
// setting spare bits must not corrupt the parsed value (C17-style
// exhaustive-bit coverage for this octet's only defined field).
func TestParse_ConfigProtocolMasksSpareBits(t *testing.T) {
	c, err := Parse([]byte{0xF8}) // spare bits all set, low 3 bits = 000
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.ConfigProtocol != ConfigProtocolPPP {
		t.Errorf("ConfigProtocol = %d, want %d (spare bits must be masked off)", c.ConfigProtocol, ConfigProtocolPPP)
	}
}

func TestParse_TruncatedEntryHeader(t *testing.T) {
	// octet3 + 2 bytes of a 3-byte-minimum entry header.
	_, err := Parse([]byte{0x00, 0x00, 0x0D})
	if err == nil {
		t.Fatal("Parse: want error for truncated entry header, got nil")
	}
}

func TestParse_TruncatedEntryContents(t *testing.T) {
	// entry declares length=4 but only 2 content octets remain.
	_, err := Parse([]byte{0x00, 0x00, 0x0D, 0x04, 0x08, 0x08})
	if err == nil {
		t.Fatal("Parse: want error for truncated entry contents, got nil")
	}
}

func TestParse_EmptyInput(t *testing.T) {
	_, err := Parse(nil)
	if err == nil {
		t.Fatal("Parse(nil): want error, got nil")
	}
	_, err = Parse([]byte{})
	if err == nil {
		t.Fatal("Parse([]byte{}): want error, got nil")
	}
}

// TestGet_NilContainer: Get/Has must be safe to call on a nil *Container
// (e.g. "request had no PCO IE at all") without a nil-pointer panic —
// callers in internal/smf/gtpc rely on this.
func TestGet_NilContainer(t *testing.T) {
	var c *Container
	if c.Has(IDDNSServerIPv4Request) {
		t.Error("nil Container Has() = true, want false")
	}
	if c.Get(IDDNSServerIPv4Request) != nil {
		t.Error("nil Container Get() != nil")
	}
}

// TestMultipleDNSServers: TS 24.008 requires multiple DNS addresses to be
// separate logical units with the same container ID, not one multi-address
// entry — Get returns the first; callers needing both must scan Entries.
func TestMultipleDNSServers(t *testing.T) {
	c := &Container{Entries: []Entry{
		NewDNSServerIPv4([4]byte{8, 8, 8, 8}),
		NewDNSServerIPv4([4]byte{8, 8, 4, 4}),
	}}
	raw := c.Marshal()
	back, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var dnsCount int
	for _, e := range back.Entries {
		if e.ID == IDDNSServerIPv4 {
			dnsCount++
		}
	}
	if dnsCount != 2 {
		t.Errorf("dnsCount = %d, want 2", dnsCount)
	}
}

// TestParse_PCSCFRequestGoldenVector: hand-derived per TS 24.008 Figure
// 10.5.136 / §10.5.6.3.1 (MS-to-network direction), a UE requesting
// P-CSCF IPv4 Address (0x000C), empty-content request entry.
//
//	octet3        = 0x00
//	entry1: 00 0C 00                             (id=0x000C, len=0)
func TestParse_PCSCFRequestGoldenVector(t *testing.T) {
	raw := []byte{0x00, 0x00, 0x0C, 0x00}
	c, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Entries) != 1 || c.Entries[0].ID != IDPCSCFIPv4Request || len(c.Entries[0].Contents) != 0 {
		t.Errorf("Entries = %+v, want one entry ID=0x000C len=0", c.Entries)
	}
	if !c.Has(IDPCSCFIPv4Request) {
		t.Error("Has(IDPCSCFIPv4Request) = false, want true")
	}
}

// TestMarshal_PCSCFResponseGoldenVector: hand-derived expected bytes per
// TS 24.008 for the network-to-MS direction, P-CSCF IPv4 Address =
// 192.0.2.10, compared against bytes computed by hand from the spec
// figure, not merely round-tripped through Parse.
//
//	octet3        = 0x00
//	entry1: 00 0C 04 C0 00 02 0A                 (id=0x000C, len=4, 192.0.2.10)
func TestMarshal_PCSCFResponseGoldenVector(t *testing.T) {
	c := &Container{
		ConfigProtocol: ConfigProtocolPPP,
		Entries:        []Entry{NewPCSCFIPv4([4]byte{192, 0, 2, 10})},
	}
	got := c.Marshal()
	want := []byte{0x00, 0x00, 0x0C, 0x04, 0xC0, 0x00, 0x02, 0x0A}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	back, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse(Marshal()): %v", err)
	}
	if len(back.Entries) != 1 || back.Entries[0].ID != IDPCSCFIPv4 {
		t.Errorf("round-trip mismatch: %+v", back)
	}
}

// TestMultiplePCSCFAddresses mirrors TestMultipleDNSServers: TS 24.008's
// own text allows more than one P-CSCF IPv4 Address logical unit (each a
// separate entry with the same container ID), with an explicit
// spec-stated 3-instance practical ceiling on the MS receiving side (this
// package itself has no such cap — internal/config/smf enforces it at
// config-validation time, matching where DNS's own local cap lives).
// TestMarshal_PCSCFIPv6ResponseGoldenVector and TestMarshal_DNSIPv6ResponseGoldenVector
// (Stage E Phase 13) mirror the IPv4 golden vectors above, hand-derived
// from TS 24.008 §10.5.6.3.1's IPv6 container content rule (128-bit
// address, container IDs 0x0001/0x0003).
func TestMarshal_PCSCFIPv6ResponseGoldenVector(t *testing.T) {
	addr := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
	c := &Container{ConfigProtocol: ConfigProtocolPPP, Entries: []Entry{NewPCSCFIPv6(addr)}}
	got := c.Marshal()
	want := append([]byte{0x00, 0x00, 0x01, 0x10}, addr[:]...) // id=0x0001, len=16(0x10)
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	back, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse(Marshal()): %v", err)
	}
	if len(back.Entries) != 1 || back.Entries[0].ID != IDPCSCFIPv6 {
		t.Errorf("round-trip mismatch: %+v", back)
	}
}

func TestMarshal_DNSIPv6ResponseGoldenVector(t *testing.T) {
	addr := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53}
	c := &Container{ConfigProtocol: ConfigProtocolPPP, Entries: []Entry{NewDNSServerIPv6(addr)}}
	got := c.Marshal()
	want := append([]byte{0x00, 0x00, 0x03, 0x10}, addr[:]...) // id=0x0003, len=16(0x10)
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal() = % X, want % X", got, want)
	}
	back, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse(Marshal()): %v", err)
	}
	if len(back.Entries) != 1 || back.Entries[0].ID != IDDNSServerIPv6 {
		t.Errorf("round-trip mismatch: %+v", back)
	}
}

func TestMultiplePCSCFAddresses(t *testing.T) {
	c := &Container{Entries: []Entry{
		NewPCSCFIPv4([4]byte{192, 0, 2, 10}),
		NewPCSCFIPv4([4]byte{192, 0, 2, 11}),
	}}
	raw := c.Marshal()
	back, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var count int
	for _, e := range back.Entries {
		if e.ID == IDPCSCFIPv4 {
			count++
		}
	}
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}
}

// FuzzParse: the PCO container arrives as untrusted network input
// forwarded verbatim by the SGW from the UE — per rule C20, seeded from
// this file's golden wire vectors.
func FuzzParse(f *testing.F) {
	f.Add([]byte{0x00, 0x00, 0x0D, 0x00, 0x00, 0x10, 0x00})
	f.Add([]byte{0x00, 0x00, 0x0D, 0x04, 0x08, 0x08, 0x08, 0x08, 0x00, 0x10, 0x02, 0x05, 0x78})
	f.Add([]byte{0x00})
	f.Add([]byte{0xF8})
	f.Add([]byte{0x00, 0x00, 0x0D})
	f.Add([]byte{0x00, 0x00, 0x0D, 0x04, 0x08, 0x08})
	f.Add([]byte{})
	f.Add([]byte{0x00, 0xFF, 0xFF, 0xFF}) // huge declared length, few bytes remain
	f.Add([]byte{0x00, 0x00, 0x0C, 0x00})
	f.Add([]byte{0x00, 0x00, 0x0C, 0x04, 0xC0, 0x00, 0x02, 0x0A})
	// Stage E Phase 13: IPv6 containers (0x0001 P-CSCF, 0x0003 DNS), a
	// 16-byte address and a truncated one.
	f.Add(append([]byte{0x00, 0x00, 0x01, 0x10}, make([]byte, 16)...))
	f.Add(append([]byte{0x00, 0x00, 0x03, 0x10}, make([]byte, 16)...))
	f.Add([]byte{0x00, 0x00, 0x01, 0x10, 0x20, 0x01})
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := Parse(raw)
		if err != nil {
			return
		}
		// A successful parse must re-marshal without panicking; byte
		// equality isn't required (Parse doesn't reject e.g. non-PPP
		// config-protocol values other than by masking), but Marshal
		// must never panic on parser output.
		_ = c.Marshal()
	})
}
