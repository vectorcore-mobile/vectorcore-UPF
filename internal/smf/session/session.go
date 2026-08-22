// Package session holds SMF-side PDN session/bearer state for the S5/S8-C
// session lifecycle (Stage A Phase 2). In-memory only — no
// checkpoint/reconcile/restore machinery; a process restart relies on the
// GTPv2-C restart-counter/Recovery IE mechanism (internal/smf/recovery,
// TS 29.274 §7.1.1/§7.1.2) for peers to detect it, not on reloading
// session state from local storage.
package session

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"vectorcore-upf/internal/smf/dataplane"
)

// FTEID is a control-plane F-TEID (TEID + IPv4) stored in session state.
type FTEID struct {
	TEID uint32
	IPv4 netip.Addr
}

// AccessType identifies which GTPv2-C access front-end a session was
// established over — S5/S8-C (3GPP E-UTRAN via SGW), S2b (untrusted
// non-3GPP/ePDG), or S2a (trusted non-3GPP/TWAN). This is the "Interface
// type" component of TS 29.274 Rel-15 §7.2.1's re-attach collision key —
// quoted directly from docs/specs/29274-f90.docx: "the existing PDN
// connection context is identified with the triplet [IMSI, EPS Bearer ID,
// Interface type], where applicable Interface type here is S2a TWAN GTP-C
// interface or S2b ePDG GTP-C interface or S5/S8 SGW GTP-C interface."
// Manager's primary key uses [IMSI, AccessType] (EPS Bearer ID is not part
// of the key: this project's session model has at most one default bearer
// collision scope per [IMSI, AccessType] pair — see Manager.Put's doc
// comment). A UE may legitimately hold simultaneous sessions across
// different AccessTypes (e.g. S5/S8-C cellular data and S2b VoWiFi voice
// at the same time) — see docs/compliance/gtpc-consolidation-and-collision-
// key-fix.md for the full audit of this behavior change from Stage D
// Phase 11b's original (incorrect) cross-front-end eviction.
type AccessType uint8

const (
	AccessTypeS5S8 AccessType = iota
	AccessTypeS2B
	AccessTypeS2A
)

// String returns the same access-type name this project's log lines and
// error messages have always used per front-end ("S5/S8-C", "S2b", "S2a").
func (a AccessType) String() string {
	switch a {
	case AccessTypeS5S8:
		return "S5/S8-C"
	case AccessTypeS2B:
		return "S2b"
	case AccessTypeS2A:
		return "S2a"
	default:
		return "unknown access type"
	}
}

// BearerQoS is the bearer-level QoS parameters carried verbatim from the
// Bearer QoS IE (TS 29.274 Rel-15 §8.15) — stored, not interpreted, same
// approach vectorcore-sgw's bearer.Bearer.QCI field documents (no
// QCI-to-characteristics mapping table is implemented; TS 23.203 would be
// required for that and is out of this phase's scope).
type BearerQoS struct {
	PCI, PVI     uint8
	PL           uint8
	QCI          uint8
	MBRUL, MBRDL uint64
	GBRUL, GBRDL uint64
}

// Session is one PDN connection's SMF-side state.
type Session struct {
	IMSI   string
	MSISDN string // "" if not provided
	MEI    string // "" if not provided
	APN    string

	// AccessType (Stage D gtpc consolidation) is which GTPv2-C access
	// front-end this session was established over — part of Manager's
	// primary key alongside IMSI, per TS 29.274 §7.2.1's collision-key
	// triplet (see AccessType's doc comment). Set once at session
	// construction, never mutated.
	AccessType AccessType

	// PDNType is ie.PDNTypeIPv4/IPv6/IPv4v6 (Stage E Phase 13) — Non-IP is
	// still rejected before a Session is ever created.
	PDNType uint8
	UEIP    netip.Addr
	// UEIPv6 (Stage E Phase 13) is this session's allocated /64 prefix
	// address, valid when PDNType is IPv6 or IPv4v6.
	UEIPv6 netip.Addr

	DefaultEBI uint8
	BearerQoS  BearerQoS

	// SGWControlFTEID is the SGW's Sender F-TEID (instance 0) from the
	// Create Session Request — the SGW's S5/S8-C address, used per rule C4
	// as the header TEID on any response/request this SMF sends to the
	// SGW for this session.
	SGWControlFTEID FTEID

	// SMFControlTEID is this SMF's own S5/S8-C TEID for the session,
	// allocated locally and advertised in the Create Session Response's
	// PGW F-TEID (instance 1). The SGW addresses subsequent Modify
	// Bearer/Delete Session Requests to this TEID (confirmed against
	// vectorcore-sgw's s5c.Client.deleteSession, which sets the DSReq
	// header TEID to sess.PGWControlFTEID.TEID — the SGW's name for what
	// this field is, from its side).
	SMFControlTEID uint32

	// SGWUserPlaneFTEID is the SGW-U's S5/S8-U F-TEID (Bearer Context
	// instance 2 in the request), if the SGW included it. Stored for
	// observability and for Phase 3/4 to hand to the UPF; not used by
	// this phase's own logic.
	SGWUserPlaneFTEID FTEID

	// UPFProvisioned is this session's user-plane state as returned by a
	// dataplane.Provisioner: the node's own PGW-U-role S5/S8-U F-TEID for
	// the default bearer, plus the PFCP SEID needed to address the UPF
	// session for release (Stage A Phase 3 — see internal/smf/dataplane).
	UPFProvisioned dataplane.Provisioned

	ChargingID uint32

	// GxSessionID is the Diameter Session-Id this session's Gx session was
	// established under (Stage C Phase 9, internal/smf/gx), or empty if
	// Gx is disabled or CCR-I failed and the session proceeded on Stage
	// B's static policy instead (see internal/config/smf.GxConfig's
	// Fallback field). Needed to send CCR-T on Delete Session and to
	// correlate an inbound RAR to this session.
	GxSessionID string

	// GySessionID is the Diameter Session-Id this session's Gy (Online
	// Charging) session was established under (Stage C Phase 10b,
	// internal/smf/gy), or empty if Gy is disabled or CCR-I failed and the
	// session proceeded on the APN's static ChargingConfig.
	// InitialVolumeQuotaBytes instead. Needed to send CCR-U (on a PFCP
	// Session Report) and CCR-T (on Delete Session).
	GySessionID string
	// S6bSessionID (Stage D Phase 11b) is the Diameter Session-Id this
	// S2b session's S6b authorization was established under
	// (internal/smf/s6b), or empty if S6b authorization is disabled for
	// this APN/deployment. Needed to send STR on Delete Session (TS
	// 29.273 §9.2.2.3.1) — unlike Gx/Gy, no index is kept for this field:
	// nothing looks a session up by its S6b Session-Id (S6b has no
	// RAR-equivalent server-initiated push in this project's scope; an
	// AAA-server-initiated Abort-Session-Request is explicitly out of
	// scope, see internal/smf/s6b's doc comment).
	S6bSessionID string
	// EstablishedAt (Stage C Phase 10c) is when this session's Create
	// Session Request was accepted — used to compute RFC 2866 §5.7's
	// Acct-Session-Time ("how many seconds the user has received service
	// for") on RADIUS Accounting-Stop, by internal/smf/radius's caller.
	// Set once at session construction, never mutated.
	EstablishedAt time.Time
	// GyCCRequestNumber is this session's next Gy CC-Request-Number (RFC
	// 4006 §8.2: "the request number... starts from zero and is
	// incremented by one for each subsequent request"). CCR-I always uses
	// 0 (see internal/smf/gy.Client.SendCCRI); this field's value is what
	// the *next* CCR-U/CCR-T should use, incremented after each send.
	GyCCRequestNumber uint32
	// GyLastReportedUsageBytes is the cumulative Used-Service-Unit octets
	// most recently reported to the OCS via CCR-U (Stage C Phase 10b,
	// driven by internal/smf/pfcpclient.ReportHandler). CCR-T on Delete
	// Session reports this same value rather than querying the UPF for a
	// fresh figure synchronously on the delete path (a documented scope
	// cut — see docs/compliance/phase10b-gy-ocs-client.md): usage between
	// the last CCR-U and session deletion is not captured in the final
	// CCR-T.
	GyLastReportedUsageBytes uint64

	// DedicatedBearer is this session's single dedicated bearer (Stage B
	// Phase 8), or nil if the APN has none configured / creation failed.
	// Scope cut: at most one per session, matching
	// internal/smf/policy.DedicatedBearerRule's doc comment. A copy (not
	// a shared pointer) is safe: DedicatedBearer's own fields are all
	// value types, same reasoning as UPFProvisioned below.
	DedicatedBearer *DedicatedBearer
}

// DedicatedBearer is one dedicated bearer's SMF-side state (Stage B Phase
// 8) — the session-scoped analogue of DefaultEBI/BearerQoS/UPFProvisioned
// above, for the bearer the SMF itself originates (TS 23.401 §4.7.3: the
// PDN GW, based on local policy) rather than one signaled by the SGW/MME.
type DedicatedBearer struct {
	EBI          uint8 // assigned by the MME in the Create Bearer Response, relayed back via the SGW
	QCI          uint8
	PCI, PVI, PL uint8
	GBRUL, GBRDL uint64
	MBRUL, MBRDL uint64
	// UplinkFTEID is the UPF's PGW-U-role S5/S8-U F-TEID for this
	// bearer (dataplane.PFCPProvisioner.ProvisionBearer's result) — the
	// dedicated-bearer analogue of UPFProvisioned.FTEID above. There is
	// no separate SEID: a dedicated bearer lives inside the same PFCP
	// session as the default bearer (UPFProvisioned.SEID), added via PFCP
	// Session Modification, not a new Session Establishment.
	UplinkFTEID FTEID
	// GxRuleName is the Charging-Rule-Name (TS 29.212 §5.3.6) of the
	// Gx-installed rule that triggered this bearer's creation (Stage C
	// Phase 9b), or "" if it was created from Stage B Phase 8's static
	// local config instead. Lets a later Charging-Rule-Remove naming this
	// rule correlate to "tear down this dedicated bearer" — see
	// internal/smf/gtpc.Handler.HandleReAuth.
	GxRuleName string
}

// sessionKey is Manager's primary key: [IMSI, AccessType] — see
// AccessType's doc comment for why this is the correct collision key per
// TS 29.274 §7.2.1, not IMSI alone. A UE may hold at most one active
// session per (IMSI, AccessType) pair, but may hold one per AccessType
// simultaneously (e.g. one S5/S8-C session and one S2b session for the
// same IMSI at the same time).
type sessionKey struct {
	imsi       string
	accessType AccessType
}

// Manager indexes sessions by [IMSI, AccessType] (the session key, see
// sessionKey) and by the SMF's own control-plane TEID (how inbound Modify
// Bearer/Delete Session Requests address this session, per
// SMFControlTEID's doc comment above) — TEIDs are drawn from one shared
// namespace across every access front-end (see teid.Allocator's shared
// construction in cmd/vectorcore-smf/main.go), so byLocalT/byGxSID/
// byCPSEID need no AccessType component: they are already
// front-end-unique.
type Manager struct {
	mu       sync.Mutex
	byKey    map[sessionKey]*Session
	byLocalT map[uint32]*Session
	byGxSID  map[string]*Session
	byCPSEID map[uint64]*Session
}

// NewManager creates an empty session manager.
func NewManager() *Manager {
	return &Manager{
		byKey:    make(map[sessionKey]*Session),
		byLocalT: make(map[uint32]*Session),
		byGxSID:  make(map[string]*Session),
		byCPSEID: make(map[uint64]*Session),
	}
}

// Put indexes a new session. Returns an error if a session for this exact
// [IMSI, AccessType] pair already exists — callers must explicitly Delete
// the prior same-access-type session first (rule C8: no silent overwrite
// on re-attach). A session for the same IMSI on a *different* AccessType
// is not a collision — see TS 29.274 §7.2.1's collision-key triplet
// (AccessType's doc comment) and
// docs/compliance/gtpc-consolidation-and-collision-key-fix.md.
func (m *Manager) Put(sess *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sessionKey{sess.IMSI, sess.AccessType}
	if _, exists := m.byKey[key]; exists {
		return fmt.Errorf("session: IMSI %s already has an active %s session", sess.IMSI, sess.AccessType)
	}
	m.byKey[key] = sess
	m.byLocalT[sess.SMFControlTEID] = sess
	if sess.GxSessionID != "" {
		m.byGxSID[sess.GxSessionID] = sess
	}
	if sess.UPFProvisioned.CPSEID != 0 {
		m.byCPSEID[sess.UPFProvisioned.CPSEID] = sess
	}
	return nil
}

// Get returns the session for [imsi, accessType], if any.
func (m *Manager) Get(imsi string, accessType AccessType) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byKey[sessionKey{imsi, accessType}]
	return s, ok
}

// GetByTEID returns the session addressed by this SMF's own control-plane
// TEID (how the SGW addresses Modify Bearer/Delete Session Requests).
func (m *Manager) GetByTEID(t uint32) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byLocalT[t]
	return s, ok
}

// GetByGxSessionID returns the session whose Gx session (Stage C Phase 9,
// internal/smf/gx) matches gxSessionID — how a PCRF-initiated RAR is
// correlated to a session (TS 29.212 §5.6.4's RAR carries only the
// Session-Id, not the IMSI).
func (m *Manager) GetByGxSessionID(gxSessionID string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byGxSID[gxSessionID]
	return s, ok
}

// GetByCPSEID returns the session whose UPFProvisioned.CPSEID (this SMF's
// own PFCP SEID for the session, Stage C Phase 10b) matches cpSEID — how
// an inbound PFCP Session Report Request's header SEID (TS 29.244 Rel-15
// §7.2.2.4.1: set to the value "previously provided by the receiving
// node", i.e. the CP's own SEID) is correlated back to a session so its
// usage can be reported to Gy. Mirrors GetByGxSessionID's shape.
func (m *Manager) GetByCPSEID(cpSEID uint64) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byCPSEID[cpSEID]
	return s, ok
}

// Delete removes the session for [imsi, accessType] and returns it (so the
// caller can release its IP lease, TEIDs, and dataplane state), or (nil,
// false) if no such session exists. Does not affect a session for the
// same imsi on a different AccessType — see Put's doc comment.
func (m *Manager) Delete(imsi string, accessType AccessType) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sessionKey{imsi, accessType}
	s, ok := m.byKey[key]
	if !ok {
		return nil, false
	}
	delete(m.byKey, key)
	delete(m.byLocalT, s.SMFControlTEID)
	if s.GxSessionID != "" {
		delete(m.byGxSID, s.GxSessionID)
	}
	if s.UPFProvisioned.CPSEID != 0 {
		delete(m.byCPSEID, s.UPFProvisioned.CPSEID)
	}
	return s, true
}

// Len returns the number of active sessions, across every AccessType.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byKey)
}

// SetDedicatedBearer records sess's dedicated bearer (Stage B Phase 8),
// mutating the session already stored under IMSI in place, under m.mu —
// dedicated bearer creation happens after the session already exists (it
// follows Create Session Response, see internal/smf/gtpc.Handler), so this
// is a genuine post-Put mutation, unlike every other Session field, which
// is fully populated before Put. Returns false if imsi has no active
// session (e.g. a re-attach raced the dedicated-bearer creation).
func (m *Manager) SetDedicatedBearer(imsi string, accessType AccessType, db *DedicatedBearer) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byKey[sessionKey{imsi, accessType}]
	if !ok {
		return false
	}
	s.DedicatedBearer = db
	return true
}

// DedicatedBearer returns imsi's session's current DedicatedBearer (or
// nil), synchronized against SetDedicatedBearer's mutation via m.mu
// (Stage C Phase 9b). Unlike every other Session field — populated once
// before Put and safe to read from an already-held *Session without
// m.mu — DedicatedBearer is mutated post-Put (see SetDedicatedBearer's
// doc comment), so a caller on a different goroutine than whatever holds
// the *Session (e.g. internal/smf/gtpc.Handler.HandleReAuth, invoked from
// the Gx client's own read loop, racing an in-flight GTPv2-C request
// goroutine for the same session) must go through this accessor rather
// than read sess.DedicatedBearer directly.
func (m *Manager) DedicatedBearer(imsi string, accessType AccessType) *DedicatedBearer {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byKey[sessionKey{imsi, accessType}]
	if !ok {
		return nil
	}
	return s.DedicatedBearer
}

// All returns a snapshot copy of every active session, for observability
// (Prometheus session-info metrics, Stage A Phase 6). Each entry is an
// independent copy — Session's
// fields are all value types (FTEID, BearerQoS, netip.Addr,
// dataplane.Provisioned) except DedicatedBearer (Stage B Phase 8, a
// pointer since it is optional and mutated post-Put — see
// SetDedicatedBearer), which is deep-copied below rather than shared.
func (m *Manager) All() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.byKey))
	for _, s := range m.byKey {
		cp := *s
		if s.DedicatedBearer != nil {
			dbCopy := *s.DedicatedBearer
			cp.DedicatedBearer = &dbCopy
		}
		out = append(out, &cp)
	}
	return out
}
