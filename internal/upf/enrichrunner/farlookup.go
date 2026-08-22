package enrichrunner

// SessionSource is the seam this component uses to read PFCP state — an
// internal/upf/pfcpserver.Server satisfies this narrow view (its own
// All() already returns deep copies per session, see that method's doc
// comment, so this adapter never holds a reference into live,
// concurrently-mutated state — rule C21: PFCP is authoritative, this
// component only ever reads a snapshot of it).
type SessionSource interface {
	All() []SessionView
}

// SessionView/PDRView/FARView are the minimal read-only shape this
// package needs out of a pfcpserver.Session — kept local rather than
// importing internal/upf/pfcpserver directly so this package has no
// import-time dependency on that package's full session/PDR/FAR types
// (mirrors internal/smf/dataplane's own local FTEID/DedicatedBearerQoS
// structs for the same reason). cmd/vectorcore-upf/main.go is expected to
// adapt a live *pfcpserver.Server into this shape.
type SessionView struct {
	PDRs map[uint16]PDRView
	FARs map[uint32]FARView
}

type PDRView struct {
	LocalTEID uint32
	FARID     uint32
}

type FARView struct {
	HasHeaderEnrichment bool
	HeaderName          string
	HeaderValue         string
}

// SessionFARLookup implements FARLookup by scanning session state for the
// uplink PDR whose LocalTEID matches, per Frame.TEID(), then returning
// its associated FAR's Header Enrichment content if any. This is a linear
// scan — acceptable at this component's expected scale (per-flow lookups
// against an active-session count in the hundreds to low thousands, not a
// hot per-packet path across millions of flows); revisit with an
// indexed lookup if that assumption stops holding.
type SessionFARLookup struct {
	sessions SessionSource
}

// NewSessionFARLookup constructs a FARLookup backed by sessions.
func NewSessionFARLookup(sessions SessionSource) *SessionFARLookup {
	return &SessionFARLookup{sessions: sessions}
}

func (l *SessionFARLookup) HeaderEnrichmentForTEID(teid uint32) (string, string, bool) {
	for _, sess := range l.sessions.All() {
		for _, pdr := range sess.PDRs {
			if pdr.LocalTEID != teid {
				continue
			}
			far, ok := sess.FARs[pdr.FARID]
			if !ok || !far.HasHeaderEnrichment {
				return "", "", false
			}
			return far.HeaderName, far.HeaderValue, true
		}
	}
	return "", "", false
}
