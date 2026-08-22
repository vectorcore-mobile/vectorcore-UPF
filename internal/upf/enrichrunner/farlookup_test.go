package enrichrunner

import "testing"

type fakeSessionSource struct{ sessions []SessionView }

func (f *fakeSessionSource) All() []SessionView { return f.sessions }

func TestSessionFARLookup_FindsEnrichmentByTEID(t *testing.T) {
	src := &fakeSessionSource{sessions: []SessionView{
		{
			PDRs: map[uint16]PDRView{1: {LocalTEID: 0x42, FARID: 5}},
			FARs: map[uint32]FARView{5: {HasHeaderEnrichment: true, HeaderName: "X-Foo", HeaderValue: "bar"}},
		},
	}}
	l := NewSessionFARLookup(src)
	name, value, ok := l.HeaderEnrichmentForTEID(0x42)
	if !ok || name != "X-Foo" || value != "bar" {
		t.Fatalf("got (%q, %q, %v), want (X-Foo, bar, true)", name, value, ok)
	}
}

func TestSessionFARLookup_NoMatchingTEID(t *testing.T) {
	l := NewSessionFARLookup(&fakeSessionSource{})
	if _, _, ok := l.HeaderEnrichmentForTEID(0x99); ok {
		t.Fatal("expected ok=false for an unknown TEID")
	}
}

func TestSessionFARLookup_FARWithoutEnrichment(t *testing.T) {
	src := &fakeSessionSource{sessions: []SessionView{
		{
			PDRs: map[uint16]PDRView{1: {LocalTEID: 0x42, FARID: 5}},
			FARs: map[uint32]FARView{5: {HasHeaderEnrichment: false}},
		},
	}}
	l := NewSessionFARLookup(src)
	if _, _, ok := l.HeaderEnrichmentForTEID(0x42); ok {
		t.Fatal("expected ok=false when the matched FAR has no Header Enrichment content")
	}
}
